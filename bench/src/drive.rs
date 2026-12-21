//! The cases of `zr-bench cluster` against a group whose replicas are
//! separate processes, from callers that reach it over the network.
//!
//! The group is made of [`node`](crate::node)s that an operator started.
//! The callers are threads of this process, which may run on another
//! machine than any node: each sends every command over the native
//! protocol to the node that is the primary of the command's partition, as
//! a client of the group would.
//!
//! A latency is measured here, at the caller, on this machine's clock
//! alone: from just before the command is handed to its connection to just
//! after the caller takes its reply. A caller takes the replies in the
//! order in which it sent the commands, as the callers of `cluster` take
//! their outcomes. So a figure of this run differs from one of `cluster`
//! by the path a command takes, and not by how it is timed (DX24008).
//!
//! This process sees the group only through the native protocol. What the
//! storage and the links of a node did is printed by the node, when it
//! stops after its set time.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zr_base::Histogram;
use zr_client::{Client, Message, Refusal, RefusalCode, Reply, RequestId};
use zr_core::placement::{
    Address as PlacementAddress, Entry as PlacementEntry, MAX_HOPS, Member as PlacementMember,
    NodeId, Route, Routes, Target, USE_CLIENT,
};
use zr_core::{PartitionRule, Partitioner, PlacementKeyError};

use crate::node::addresses;
use crate::{
    Args, ClientShare, GateGuard, KeyBuf, Load, OPEN_LOOP_GRACE, OPEN_LOOP_MAX_QUEUED,
    OPEN_LOOP_WRITE_TIMEOUT, PhaseGate, ROUTING_SEED, Report, due_after, is_would_block_or_timeout,
    on_their_way_at_most, scheduled_count,
};

/// How long the driver waits before it asks again which node is the
/// primary of a partition.
const READY_POLL: Duration = Duration::from_millis(5);

/// How long connecting to a node may take.
const CONNECT: Duration = Duration::from_secs(5);

/// How long a caller waits for a reply before it gives its connection up.
const REPLY_PATIENCE: Duration = Duration::from_secs(30);

/// Maximum distinct node connections a single benchmark caller keeps open at
/// once, covering both initial `--nodes` seeds and dynamically learned fleet
/// addresses.
const MAX_CALLER_CONNS: usize = 256;

/// The options that say what load the cases have: those of `cluster`, with
/// its defaults.
pub const CASE_OPTIONS: &[&str] = &[
    "threads", "depth", "seconds", "duration", "keys", "payload", "idem", "rate",
];

/// The load of the cases of `cluster`, wherever their callers run: the
/// case the command line asks for, which is followed by one caller with one
/// command at a time.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cases {
    /// `--threads`: the callers.
    pub threads: usize,
    /// `--depth`: how many commands each caller keeps on their way.
    pub depth: usize,
    /// `--seconds`, or `--duration`: how long each loop runs.
    pub duration: Duration,
    /// `--keys`, `--payload` and `--idem`: what each command is.
    pub load: Load,
    /// `--rate`: commands per second for open-loop runs.
    pub rate: u64,
    /// Whether `--rate` was explicitly passed on the command line.
    pub rate_given: bool,
}

impl Cases {
    /// Reads the load from a command line. What the line leaves out is as
    /// `cluster` has it: 4 callers with 64 commands each on their way, for
    /// 5 seconds, plain deposits over 10,000 keys.
    pub fn from_args(args: &Args) -> Cases {
        assert!(
            args.get("seconds").is_none() || args.get("duration").is_none(),
            "--seconds and --duration are two names for one option: give one"
        );
        let seconds: f64 = match args.get("duration") {
            Some(_) => args.num("duration", 5.0),
            None => args.num("seconds", 5.0),
        };
        Cases {
            threads: args.num("threads", 4),
            depth: args.num("depth", 64),
            duration: Duration::from_secs_f64(seconds),
            load: Load {
                keys: args.num("keys", 10_000),
                payload: args.num("payload", 0),
                idem: args.switch("idem", false),
            },
            rate: args.num("rate", 100_000),
            rate_given: args.get("rate").is_some(),
        }
    }

    /// The `--rate` value when explicitly passed on the command line and
    /// greater than zero, selecting open-loop mode. Returns `None` when
    /// omitted or `--rate 0`.
    pub fn given_rate(&self) -> Option<u64> {
        (self.rate_given && self.rate > 0).then_some(self.rate)
    }
}

/// The options of `zr-bench drive` that say where the group is. The
/// program reads [`CASE_OPTIONS`] beside these.
pub const DRIVE_OPTIONS: &[&str] = &["nodes", "partitions"];

/// Where the group is that `zr-bench drive` runs the cases against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriveOptions {
    /// `--nodes`: the addresses at which the nodes take the native
    /// protocol, in the order of their numbers.
    pub nodes: Vec<SocketAddr>,
    /// `--partitions`: how many partitions each node has. It must be what
    /// the nodes were started with, since it says which commands go
    /// together to one primary.
    pub partitions: u32,
}

impl DriveOptions {
    /// Reads the options of a command line. Panics on a value that cannot
    /// be read, as every run of `zr-bench` does.
    pub fn from_args(args: &Args) -> DriveOptions {
        assert!(
            args.words.len() == 1,
            "{}: drive takes options only",
            args.words.join(" ")
        );
        let nodes = args.get("nodes").unwrap_or_else(|| {
            panic!("--nodes: the addresses at which the nodes take the native protocol, by number")
        });
        let partitions = args.num("partitions", 4);
        assert!(partitions > 0, "--partitions 0: a node has one or more");
        DriveOptions {
            nodes: addresses("nodes", nodes),
            partitions,
        }
    }
}

/// A group whose nodes are other processes, as a process that drives it
/// sees it: seed addresses where nodes take the native protocol, and
/// [`zr_core::placement::Routes`] tracking each partition's members, leader,
/// and dynamically learned client addresses.
pub struct RemoteGroup {
    nodes: Arc<[SocketAddr]>,
    /// Where each key goes: as the nodes place it, with the bench's seed.
    placement: Partitioner,
    /// Shared placement routes discovered during [`Self::wait_ready`] and
    /// cloned into each caller thread of [`drive_loop`].
    routes: Arc<Mutex<Routes>>,
    /// Reverse lookup of TLV-verified client addresses to their node numbers.
    addr_to_node: Arc<Mutex<HashMap<SocketAddr, NodeId>>>,
    /// Whether any `NotLeader` refusal has carried a `RefusalRoute` TLV
    /// revealing fleet membership (disabling legacy seed-index guessing).
    tlv_seen: Arc<AtomicBool>,
}

impl RemoteGroup {
    /// A group of the nodes that take the native protocol at `nodes`, in
    /// the order of their numbers (or one or more seed addresses of a larger
    /// fleet), each with `partitions` partitions under
    /// [`PartitionRule::WholeKey`]. Nothing is sent yet.
    pub fn new(nodes: Vec<SocketAddr>, partitions: u32) -> RemoteGroup {
        assert!(!nodes.is_empty(), "a group has one node or more");
        assert!(partitions > 0, "a node has one partition or more");
        let seeds: Vec<String> = nodes.iter().map(ToString::to_string).collect();
        RemoteGroup {
            nodes: nodes.into(),
            placement: Partitioner::new(partitions, ROUTING_SEED),
            routes: Arc::new(Mutex::new(Routes::new(partitions, seeds))),
            addr_to_node: Arc::new(Mutex::new(HashMap::new())),
            tlv_seen: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Like [`RemoteGroup::new`], placing keys according to `rule`.
    pub fn with_rule(
        nodes: Vec<SocketAddr>,
        partitions: u32,
        rule: PartitionRule,
    ) -> Result<RemoteGroup, PlacementKeyError> {
        assert!(!nodes.is_empty(), "a group has one node or more");
        assert!(partitions > 0, "a node has one partition or more");
        let placement = Partitioner::new(partitions, ROUTING_SEED).with_rule(rule)?;
        let seeds: Vec<String> = nodes.iter().map(ToString::to_string).collect();
        Ok(RemoteGroup {
            nodes: nodes.into(),
            placement,
            routes: Arc::new(Mutex::new(Routes::new(partitions, seeds))),
            addr_to_node: Arc::new(Mutex::new(HashMap::new())),
            tlv_seen: Arc::new(AtomicBool::new(false)),
        })
    }

    /// How many seed nodes were supplied to the driver.
    pub fn nodes(&self) -> usize {
        self.nodes.len()
    }

    /// Returns the learned [`Route`] for `partition`, if any.
    pub fn route(&self, partition: u32) -> Option<Route> {
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .route(partition)
            .cloned()
    }

    /// Total distinct client addresses known across initial `--nodes` seeds and
    /// routes learned from `NotLeader` TLV refusals.
    pub fn discovered_nodes(&self) -> usize {
        let mut addrs: BTreeSet<SocketAddr> = self.nodes.iter().copied().collect();
        let map = self.addr_to_node.lock().unwrap_or_else(|e| e.into_inner());
        addrs.extend(map.keys().copied());
        addrs.len()
    }

    /// Finds the primary of every partition, for at most `patience`, and
    /// updates [`Routes`] so each partition's commands go there from then on.
    /// Returns the primary node number of each partition.
    ///
    /// The primary of a partition is found by asking: the balance of a key
    /// of that partition is asked of the current [`Routes::target`], which
    /// answers if it is the primary, and otherwise refuses with `NotLeader`
    /// carrying either a `RefusalRoute` TLV or a leader hint, which updates
    /// [`Routes`] and directs the next attempt.
    pub fn wait_ready(&self, patience: Duration) -> io::Result<Vec<usize>> {
        let deadline = Instant::now() + patience;
        let partitions = self.placement.partitions();
        let mut routes = self
            .routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut addr_to_node = self
            .addr_to_node
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut tlv_seen = self.tlv_seen.load(Ordering::Acquire);
        let mut clients: HashMap<SocketAddr, Client> = HashMap::new();
        let keys: Vec<String> = (0..partitions)
            .map(|partition| {
                (0u64..)
                    .map(|i| format!("ready{i}"))
                    .find(|key| self.placement.partition_of(key.as_bytes()) == partition)
                    .expect("some key falls in every partition")
            })
            .collect();
        // Resolve partitions round-robin so a single-seed caller learns fleet
        // client addresses from unheld partitions even if the seed holds
        // partition 0 as a backup without an inline TLV route.
        let mut winners: Vec<Option<(Option<NodeId>, SocketAddr)>> =
            vec![None; partitions as usize];
        let mut hinted_hops: Vec<Option<NodeId>> = vec![None; partitions as usize];
        let mut hop_counts: Vec<u32> = vec![0; partitions as usize];
        let mut remaining = partitions as usize;

        while remaining > 0 {
            let mut progressed = false;
            for partition in 0..partitions {
                let p_idx = partition as usize;
                if winners[p_idx].is_some() {
                    continue;
                }
                let (target_node, addr, addr_str) = resolve_partition_target(
                    &routes,
                    partition,
                    &self.nodes,
                    &mut hinted_hops[p_idx],
                    &mut hop_counts[p_idx],
                );
                // Only verified node IDs (from route targets or TLV entries) are
                // recorded into `routes.answered` / `addr_to_node`.
                let verified_node = target_node.or_else(|| addr_to_node.get(&addr).copied());
                let known_before = addr_to_node.len();
                match ask(&mut clients, addr, &keys[p_idx]) {
                    Ok(Reply::Answer { .. }) => {
                        routes.answered(partition, verified_node, &addr_str);
                        if let Some(nid) = verified_node {
                            addr_to_node.entry(addr).or_insert(nid);
                        }
                        hinted_hops[p_idx] = None;
                        hop_counts[p_idx] = 0;
                        winners[p_idx] = Some((verified_node, addr));
                        remaining -= 1;
                        progressed = true;
                    }
                    Ok(Reply::Refused(refusal)) if refusal.code == RefusalCode::NotLeader => {
                        let hop = apply_not_leader(
                            &mut routes,
                            &mut addr_to_node,
                            &mut tlv_seen,
                            &self.nodes,
                            partition,
                            verified_node,
                            addr,
                            &addr_str,
                            &refusal,
                        );
                        if hop.is_some() && hop_counts[p_idx] < MAX_HOPS {
                            hinted_hops[p_idx] = hop;
                        } else {
                            hinted_hops[p_idx] = None;
                            hop_counts[p_idx] = 0;
                        }
                        let (_, next_addr, _) = resolve_target(&routes, partition, &self.nodes);
                        if addr_to_node.len() > known_before
                            || hinted_hops[p_idx].is_some()
                            || next_addr != addr
                        {
                            progressed = true;
                        }
                    }
                    Ok(_) => {
                        hinted_hops[p_idx] = None;
                        hop_counts[p_idx] = 0;
                        routes.failed(partition, target_node, &addr_str);
                    }
                    Err(_) => {
                        clients.remove(&addr);
                        hinted_hops[p_idx] = None;
                        hop_counts[p_idx] = 0;
                        routes.failed(partition, target_node, &addr_str);
                    }
                }
            }
            if remaining == 0 {
                break;
            }
            if Instant::now() >= deadline {
                let missing = winners.iter().position(Option::is_none).unwrap_or(0);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("partition {missing} found no primary in {patience:?}"),
                ));
            }
            if !progressed {
                std::thread::sleep(READY_POLL);
            }
        }

        let primaries: Vec<usize> = winners
            .into_iter()
            .map(|winner| {
                let (node_opt, addr) = winner.expect("every partition resolved");
                let resolved = node_opt
                    .or_else(|| addr_to_node.get(&addr).copied())
                    .or_else(|| {
                        (!tlv_seen)
                            .then(|| seed_node_id(&self.nodes, addr))
                            .flatten()
                    })
                    .unwrap_or(0);
                usize::from(resolved)
            })
            .collect();

        *self.routes.lock().unwrap_or_else(|e| e.into_inner()) = routes;
        *self.addr_to_node.lock().unwrap_or_else(|e| e.into_inner()) = addr_to_node;
        self.tlv_seen.store(tlv_seen, Ordering::Release);
        Ok(primaries)
    }
}

/// Resolves the next destination for `partition`: consumes a pending
/// `Routes::refused` hop up to [`MAX_HOPS`] consecutive redirects before
/// falling back cleanly to [`Routes::target`].
fn resolve_partition_target(
    routes: &Routes,
    partition: u32,
    seeds: &[SocketAddr],
    hinted_hop: &mut Option<NodeId>,
    consecutive_hops: &mut u32,
) -> (Option<NodeId>, SocketAddr, String) {
    if let Some(hop) = hinted_hop.take() {
        if *consecutive_hops < MAX_HOPS
            && let Some(addr_str) = routes.address(hop)
            && let Ok(sock) = addr_str.parse::<SocketAddr>()
        {
            *consecutive_hops += 1;
            return (Some(hop), sock, addr_str.to_string());
        }
        *consecutive_hops = 0;
    }
    resolve_target(routes, partition, seeds)
}

/// Resolves [`Routes::target`] into `(optional_node_id, socket_addr, text)`.
fn resolve_target(
    routes: &Routes,
    partition: u32,
    seeds: &[SocketAddr],
) -> (Option<NodeId>, SocketAddr, String) {
    match routes.target(partition) {
        Target::Leader(n, a) | Target::Member(n, a) => match a.parse::<SocketAddr>() {
            Ok(sock) => (Some(n), sock, a.to_string()),
            Err(_) => {
                let sock = seeds[0];
                (None, sock, sock.to_string())
            }
        },
        Target::Answered(a) | Target::Seed(a) => match a.parse::<SocketAddr>() {
            Ok(sock) => (None, sock, a.to_string()),
            Err(_) => {
                let sock = seeds[0];
                (None, sock, sock.to_string())
            }
        },
        _ => {
            let sock = seeds[0];
            (None, sock, sock.to_string())
        }
    }
}

fn seed_node_id(seeds: &[SocketAddr], addr: SocketAddr) -> Option<NodeId> {
    if seeds.len() <= 1 {
        return None;
    }
    seeds
        .iter()
        .position(|&s| s == addr)
        .and_then(|idx| u16::try_from(idx).ok())
        .filter(|&n| n != u16::MAX)
}

/// Converts a `NotLeader` [`Refusal`] into a placement [`PlacementEntry`] and
/// `own` flag, learning any `USE_CLIENT` addresses carried in `refusal.route`,
/// and returns the next hop suggested by [`Routes::refused`].
#[allow(clippy::too_many_arguments)]
fn apply_not_leader(
    routes: &mut Routes,
    addr_to_node: &mut HashMap<SocketAddr, NodeId>,
    tlv_seen: &mut bool,
    seeds: &[SocketAddr],
    partition: u32,
    verified_from: Option<NodeId>,
    from_addr: SocketAddr,
    from_addr_str: &str,
    refusal: &Refusal,
) -> Option<NodeId> {
    let from = verified_from.unwrap_or(u16::MAX);
    // Guard against cross-partition misrouted refusals: ignore any route payload
    // naming another partition rather than poisoning `partition`'s route.
    if refusal.partition.is_some_and(|p| p != partition) {
        return routes.refused(partition, from, from_addr_str, None, false);
    }
    if let Some(rt) = refusal.route.as_deref() {
        if !rt.members.is_empty() || rt.address.is_some() {
            *tlv_seen = true;
        }
        let mut members: Vec<PlacementMember> = Vec::with_capacity(rt.members.len());
        for (node, addr_str) in &rt.members {
            let resolved = if !addr_str.is_empty() {
                if let Ok(sock) = addr_str.parse::<SocketAddr>() {
                    if rt.own {
                        addr_to_node.insert(sock, *node);
                    } else {
                        addr_to_node.entry(sock).or_insert(*node);
                    }
                }
                Some(addr_str.as_str())
            } else if refusal.leader == Some(*node)
                && let Some(leader_addr) = rt.address.as_deref().filter(|a| !a.is_empty())
            {
                if let Ok(sock) = leader_addr.parse::<SocketAddr>() {
                    if rt.own {
                        addr_to_node.insert(sock, *node);
                    } else {
                        addr_to_node.entry(sock).or_insert(*node);
                    }
                }
                Some(leader_addr)
            } else {
                routes.address(*node)
            };
            if let Some(a_str) = resolved
                && let Ok(pa) = PlacementAddress::new(USE_CLIENT, a_str)
                && let Ok(pm) = PlacementMember::new(*node, 0, vec![pa])
            {
                members.push(pm);
            }
        }
        if let (Some(leader), Some(addr_str)) = (refusal.leader, rt.address.as_deref())
            && !addr_str.is_empty()
            && let Ok(sock) = addr_str.parse::<SocketAddr>()
        {
            if rt.own {
                addr_to_node.insert(sock, leader);
            } else {
                addr_to_node.entry(sock).or_insert(leader);
            }
        }
        if members.is_empty()
            && let Some(leader) = refusal.leader
        {
            let leader_addr = rt
                .address
                .as_deref()
                .filter(|a| !a.is_empty())
                .or_else(|| routes.address(leader));
            if let Some(a_str) = leader_addr
                && let Ok(pa) = PlacementAddress::new(USE_CLIENT, a_str)
                && let Ok(pm) = PlacementMember::new(leader, 0, vec![pa])
            {
                members.push(pm);
            }
        }
        let leader = refusal
            .leader
            .filter(|l| members.iter().any(|m| m.node() == *l));
        let entry = (!members.is_empty())
            .then(|| {
                PlacementEntry::new(
                    partition,
                    rt.count,
                    rt.epoch.unwrap_or(0),
                    leader.and(rt.view),
                    leader,
                    members,
                )
                .ok()
            })
            .flatten();
        return routes.refused(partition, from, from_addr_str, entry.as_ref(), rt.own);
    }

    // Legacy or held-backup refusal without `RefusalRoute` TLV.
    // Restrict index-based seed guessing strictly to legacy no-TLV groups.
    let allow_legacy_seed_guess = !*tlv_seen && seeds.len() > 1;
    let legacy_from = if from != u16::MAX {
        from
    } else if allow_legacy_seed_guess {
        seed_node_id(seeds, from_addr).unwrap_or(u16::MAX)
    } else {
        u16::MAX
    };
    let target_leader = refusal.leader.filter(|&l| l != legacy_from).or_else(|| {
        if allow_legacy_seed_guess {
            let cur_idx = seeds.iter().position(|&s| s == from_addr).unwrap_or(0);
            let next = next_node(cur_idx, refusal.leader, seeds.len());
            u16::try_from(next).ok().filter(|&n| n != u16::MAX)
        } else {
            None
        }
    });
    let entry = target_leader.and_then(|leader| {
        let leader_addr = routes.address(leader).map(str::to_string).or_else(|| {
            allow_legacy_seed_guess
                .then(|| seeds.get(usize::from(leader)).map(ToString::to_string))
                .flatten()
        })?;
        let prev = routes.route(partition);
        let mut ids: Vec<NodeId> = prev.map_or_else(Vec::new, |r| r.members().to_vec());
        if legacy_from != u16::MAX && !ids.contains(&legacy_from) {
            ids.push(legacy_from);
        }
        if !ids.contains(&leader) {
            ids.push(leader);
        }
        let mut members = Vec::with_capacity(ids.len());
        for nid in ids {
            let addr_opt = if nid == leader {
                Some(leader_addr.clone())
            } else if nid == legacy_from {
                Some(from_addr_str.to_string())
            } else {
                routes.address(nid).map(str::to_string).or_else(|| {
                    allow_legacy_seed_guess
                        .then(|| seeds.get(usize::from(nid)).map(ToString::to_string))
                        .flatten()
                })
            };
            if let Some(a_str) = addr_opt
                && let Ok(pa) = PlacementAddress::new(USE_CLIENT, &a_str)
                && let Ok(pm) = PlacementMember::new(nid, 0, vec![pa])
            {
                members.push(pm);
            }
        }
        if members.is_empty() {
            return None;
        }
        let (count, epoch, view) = match prev {
            Some(r) => (
                r.count(),
                r.epoch(),
                if r.leader() == Some(leader) {
                    r.view().unwrap_or(0).min(u64::MAX - 1)
                } else {
                    r.view()
                        .map_or(0, |v| v.saturating_add(1))
                        .min(u64::MAX - 1)
                },
            ),
            None => (0, 0, 0),
        };
        PlacementEntry::new(partition, count, epoch, Some(view), Some(leader), members).ok()
    });
    routes.refused(partition, legacy_from, from_addr_str, entry.as_ref(), false)
}

/// Asks the node at `addr` for the balance of `key`, over the connection
/// cached in `clients`, which is opened if there is none.
fn ask(
    clients: &mut HashMap<SocketAddr, Client>,
    addr: SocketAddr,
    key: &str,
) -> io::Result<Reply> {
    let client = match clients.entry(addr) {
        std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
        std::collections::hash_map::Entry::Vacant(e) => {
            let mut made = Client::connect_timeout(&addr, CONNECT)?;
            made.set_read_timeout(Some(CONNECT))?;
            e.insert(made)
        }
    };
    client.query("balance", key.to_owned(), "")
}

/// The node to send to after a `NotLeader` refusal from `node` in a group
/// of `nodes`: the one it names, or the next.
fn next_node(node: usize, leader: Option<u16>, nodes: usize) -> usize {
    match leader.map(usize::from) {
        Some(leader) if leader < nodes && leader != node => leader,
        _ => (node + 1) % nodes,
    }
}

struct ConnSlot {
    client: Client,
    /// Replies read while waiting for an earlier request on this node.
    early: HashMap<RequestId, Reply>,
}

/// The connections of one caller, keyed dynamically by node address so callers
/// can reach both seed nodes and fleet nodes learned through [`Routes`].
struct Lines {
    conns: HashMap<SocketAddr, ConnSlot>,
    /// How many replies a connection may hold for the caller.
    depth: usize,
    /// Optional non-blocking write timeout applied to newly opened connections.
    write_timeout: Option<Duration>,
}

impl Lines {
    fn new(depth: usize) -> Lines {
        Lines {
            conns: HashMap::new(),
            depth,
            write_timeout: None,
        }
    }

    fn new_open_loop() -> Lines {
        Lines {
            conns: HashMap::new(),
            depth: OPEN_LOOP_MAX_QUEUED,
            write_timeout: Some(OPEN_LOOP_WRITE_TIMEOUT),
        }
    }

    fn connect(&mut self, addr: SocketAddr) -> io::Result<()> {
        let mut made = Client::connect_timeout(&addr, CONNECT)?;
        made.set_read_timeout(Some(REPLY_PATIENCE))?;
        if let Some(wt) = self.write_timeout {
            made.set_write_timeout(Some(wt))?;
        }
        let max_queued = if self.write_timeout.is_some() {
            self.depth.max(OPEN_LOOP_MAX_QUEUED)
        } else {
            self.depth.max(1) + 1024
        };
        made.set_max_queued(max_queued);
        // What is queued goes out in one write when the caller next flushes
        // or waits for a reply.
        made.set_autoflush(false);
        self.conns.insert(
            addr,
            ConnSlot {
                client: made,
                early: HashMap::new(),
            },
        );
        Ok(())
    }

    fn warm(&mut self, addrs: impl IntoIterator<Item = SocketAddr>) {
        for addr in addrs {
            if !self.conns.contains_key(&addr) && self.conns.len() < MAX_CALLER_CONNS {
                let _ = self.connect(addr);
            }
        }
    }

    /// Queues `message` for `addr`, on a connection that is made if the
    /// caller has none to that address. Evicts an idle connection when at
    /// [`MAX_CALLER_CONNS`]. It goes out when the caller next flushes or waits
    /// for a reply.
    fn send(
        &mut self,
        addr: SocketAddr,
        message: Message,
        is_in_flight: impl Fn(SocketAddr) -> bool,
    ) -> io::Result<RequestId> {
        if !self.conns.contains_key(&addr) {
            if self.conns.len() >= MAX_CALLER_CONNS {
                let victim = self
                    .conns
                    .iter()
                    .find(|&(&cand, slot)| {
                        slot.client.unsent() == 0 && slot.early.is_empty() && !is_in_flight(cand)
                    })
                    .map(|(&cand, _)| cand);
                if let Some(evict) = victim {
                    self.conns.remove(&evict);
                } else {
                    return Err(io::Error::other("caller connection table full"));
                }
            }
            self.connect(addr)?;
        }
        self.conns
            .get_mut(&addr)
            .ok_or(io::ErrorKind::NotConnected)?
            .client
            .send(message)
    }

    /// Non-blockingly flushes every connection with unsent bytes, returning any
    /// addresses that failed fatally (ignoring `WouldBlock` and `TimedOut`).
    fn flush_all(&mut self) -> Vec<SocketAddr> {
        let mut dead = Vec::new();
        for (&addr, slot) in &mut self.conns {
            if slot.client.unsent() > 0 {
                match slot.client.flush() {
                    Ok(()) => {}
                    Err(e) if is_would_block_or_timeout(&e) => {}
                    Err(_) => dead.push(addr),
                }
            }
        }
        dead
    }

    /// The reply of `addr` to `request`, which is waited for unless it has
    /// been read already.
    fn reply(&mut self, addr: SocketAddr, request: RequestId) -> io::Result<Reply> {
        if let Some(slot) = self.conns.get_mut(&addr)
            && let Some(reply) = slot.early.remove(&request)
        {
            return Ok(reply);
        }
        loop {
            // Before the caller sleeps on one node, what it has queued for
            // the others is sent.
            for (&other, slot) in &mut self.conns {
                if other != addr && slot.client.unsent() > 0 {
                    match slot.client.flush() {
                        // Replies of that node have to be taken first: the
                        // caller comes to them in their turn.
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        flushed => flushed?,
                    }
                }
            }
            let slot = self
                .conns
                .get_mut(&addr)
                .ok_or(io::ErrorKind::NotConnected)?;
            let outbound = slot.client.recv()?;
            if outbound.request == request {
                return Ok(outbound.reply);
            }
            slot.early.insert(outbound.request, outbound.reply);
        }
    }
}

/// One caller of [`drive_loop`]: keeps `depth` commands on their way, and
/// never less than one, for `duration` from when its thread first runs,
/// and then waits for the last of them, as a caller of `cluster` does. Its
/// first commands go out at that instant.
///
/// Each caller maintains a thread-local [`Routes`] copy seeded from
/// [`RemoteGroup`], avoiding lock contention on the hot path while adapting to
/// `NotLeader` refusals and dynamically learned fleet addresses.
#[allow(clippy::too_many_arguments)]
fn caller(
    mut lines: Lines,
    seeds: Arc<[SocketAddr]>,
    mut routes: Routes,
    mut addr_to_node: HashMap<SocketAddr, NodeId>,
    mut tlv_seen: bool,
    placement: Partitioner,
    thread: usize,
    depth: usize,
    load: Load,
    duration: Duration,
) -> ClientShare {
    let began = Instant::now();
    let deadline = began + duration;
    let mut first = Some(began);
    let mut latency = Histogram::new();
    let mut refused_latency = Histogram::new();
    let (mut ops, mut failed) = (0u64, 0u64);
    let mut refused = BTreeMap::new();
    let mut next = thread as u64 * 1_000_003;
    let mut idem = load.idem_keys();
    let partitions = placement.partitions() as usize;
    let mut hinted_hops: Vec<Option<NodeId>> = vec![None; partitions];
    let mut hop_counts: Vec<u32> = vec![0; partitions];
    let mut waiting: VecDeque<(Instant, u32, Option<NodeId>, SocketAddr, String, RequestId)> =
        VecDeque::new();
    // Commands that were given up without an answer.
    let mut unanswered = 0u64;
    'run: loop {
        if first.take().unwrap_or_else(Instant::now) < deadline {
            while waiting.len() < depth.max(1) {
                // The clock starts before the command is handed over, as
                // it does for a caller in the primary's process.
                let sent = Instant::now();
                next += 1;
                let key = KeyBuf::new(next, load.keys);
                let partition = placement.partition_of(key.as_bytes());
                let p_idx = partition as usize;
                let (node_opt, addr, addr_str) = resolve_partition_target(
                    &routes,
                    partition,
                    &seeds,
                    &mut hinted_hops[p_idx],
                    &mut hop_counts[p_idx],
                );
                match lines.send(addr, load.message(&key, &mut idem), |cand| {
                    waiting.iter().any(|w| w.3 == cand)
                }) {
                    Ok(request) => {
                        waiting.push_back((sent, partition, node_opt, addr, addr_str, request))
                    }
                    Err(_) => {
                        hinted_hops[p_idx] = None;
                        hop_counts[p_idx] = 0;
                        routes.failed(partition, node_opt, &addr_str);
                        unanswered += 1;
                        break 'run;
                    }
                }
            }
        }
        let Some((sent, partition, node_opt, addr, addr_str, request)) = waiting.pop_front() else {
            break;
        };
        let p_idx = partition as usize;
        let Ok(reply) = lines.reply(addr, request) else {
            hinted_hops[p_idx] = None;
            hop_counts[p_idx] = 0;
            routes.failed(partition, node_opt, &addr_str);
            unanswered += 1;
            break;
        };
        let took = sent.elapsed().as_nanos() as u64;
        let verified_node = node_opt.or_else(|| addr_to_node.get(&addr).copied());
        let why = match &reply {
            Reply::Accepted { .. } => {
                latency.record(took);
                ops += 1;
                routes.answered(partition, verified_node, &addr_str);
                hinted_hops[p_idx] = None;
                hop_counts[p_idx] = 0;
                continue;
            }
            Reply::Rejected { .. } => "Rejected".to_string(),
            Reply::Refused(refusal) => {
                if refusal.code == RefusalCode::NotLeader {
                    let hop = apply_not_leader(
                        &mut routes,
                        &mut addr_to_node,
                        &mut tlv_seen,
                        &seeds,
                        partition,
                        verified_node,
                        addr,
                        &addr_str,
                        refusal,
                    );
                    if hop.is_some() && hop_counts[p_idx] < MAX_HOPS {
                        hinted_hops[p_idx] = hop;
                    } else {
                        hinted_hops[p_idx] = None;
                        hop_counts[p_idx] = 0;
                    }
                }
                format!("{:?}", refusal.code)
            }
            _ => "Other".to_string(),
        };
        refused_latency.record(took);
        failed += 1;
        *refused.entry(why).or_default() += 1;
    }
    unanswered += waiting.len() as u64;
    if unanswered > 0 {
        failed += unanswered;
        *refused.entry("unanswered".to_string()).or_default() += unanswered;
    }
    (ops, failed, latency, refused_latency, refused)
}

/// Keeps `depth` commands of `load` on their way from each of `threads`
/// threads for `duration`, as [`group_loop`](crate::group_loop) does,
/// against a group or fleet whose nodes are other processes: each caller has
/// connections of its own and routes every command through
/// [`zr_core::placement::Routes`].
///
/// A command refused with `NotLeader` counts as failed, and updates the
/// caller's [`Routes`] from the refusal's `RefusalRoute` TLV or leader hint
/// so the partition's next commands go straight to the new primary.
pub fn drive_loop(
    group: &RemoteGroup,
    threads: usize,
    depth: usize,
    load: &Load,
    duration: Duration,
) -> Report {
    let load = *load;
    let started = Instant::now();
    let base_routes = group
        .routes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let base_map = group
        .addr_to_node
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let base_tlv_seen = group.tlv_seen.load(Ordering::Acquire);
    let workers: Vec<_> = (0..threads.max(1))
        .map(|t| {
            let lines = Lines::new(depth);
            let seeds = group.nodes.clone();
            let routes = base_routes.clone();
            let addr_map = base_map.clone();
            let placement = group.placement;
            std::thread::spawn(move || {
                caller(
                    lines,
                    seeds,
                    routes,
                    addr_map,
                    base_tlv_seen,
                    placement,
                    t,
                    depth,
                    load,
                    duration,
                )
            })
        })
        .collect();
    let mut report = Report {
        name: format!(
            "cluster: a group of {} in separate processes, callers over the native protocol, \
             {threads} threads x {depth} on their way, {load}",
            group.discovered_nodes().max(group.nodes.len())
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
    report
}

/// Sends `rate` commands of `load` a second across `senders` threads against a
/// [`RemoteGroup`] for `duration`, pre-warming each caller's `Lines`,
/// timing every reply from its scheduled due instant, and updating routes on
/// `NotLeader` refusals.
pub fn drive_open_loop(
    group: &RemoteGroup,
    rate: u64,
    load: &Load,
    duration: Duration,
    senders: usize,
) -> Report {
    let load = *load;
    let rate = rate.max(1);
    let senders = senders.max(1);
    let total_scheduled = scheduled_count(duration, rate);
    let base_routes = group
        .routes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let base_map = group
        .addr_to_node
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let base_tlv_seen = group.tlv_seen.load(Ordering::Acquire);
    let mut warm_addrs: BTreeSet<SocketAddr> = group.nodes.iter().copied().collect();
    warm_addrs.extend(base_map.keys().copied());
    for p in 0..group.placement.partitions() {
        if let Some(route) = base_routes.route(p) {
            for &node in route.members() {
                if let Some(addr_str) = base_routes.address(node)
                    && let Ok(sock) = addr_str.parse::<SocketAddr>()
                {
                    warm_addrs.insert(sock);
                }
            }
        }
    }
    let warm_addrs: Arc<[SocketAddr]> = warm_addrs.into_iter().collect();
    let gate = PhaseGate::new(senders);
    let mut main_guard = GateGuard::new(&gate);
    let workers: Vec<_> = (0..senders)
        .map(|first| {
            let seeds = group.nodes.clone();
            let mut routes = base_routes.clone();
            let mut addr_to_node = base_map.clone();
            let mut tlv_seen = base_tlv_seen;
            let placement = group.placement;
            let warm_addrs = Arc::clone(&warm_addrs);
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || {
                let mut guard = GateGuard::new(&gate);
                let mut lines = Lines::new_open_loop();
                lines.warm(warm_addrs.iter().copied());
                let mut latency = Histogram::new();
                let mut refused_latency = Histogram::new();
                let (mut ops, mut failed) = (0u64, 0u64);
                let mut refused: BTreeMap<String, u64> = BTreeMap::new();
                let Some(started) = gate.worker_ready() else {
                    guard.disarm();
                    return (0, 0, latency, refused_latency, refused);
                };
                let give_up = started + duration + OPEN_LOOP_GRACE;
                let step = senders as u64;
                let mut next = first as u64;
                let mut idem = load.idem_keys();
                let partitions = placement.partitions() as usize;
                let mut hinted_hops: Vec<Option<NodeId>> = vec![None; partitions];
                let mut hop_counts: Vec<u32> = vec![0; partitions];
                let mut pending: VecDeque<(
                    Instant,
                    u32,
                    Option<NodeId>,
                    SocketAddr,
                    String,
                    Message,
                )> = VecDeque::new();
                type InFlightMeta = (Instant, u32, Option<NodeId>, String);
                type InFlightMap = HashMap<(SocketAddr, RequestId), InFlightMeta>;
                let mut in_flight: InFlightMap = HashMap::new();
                let mut dead_until: HashMap<SocketAddr, Instant> = HashMap::new();
                let mut unsent = 0u64;
                let mut unanswered = 0u64;

                let drop_conn = |addr: SocketAddr,
                                 lines: &mut Lines,
                                 in_flight: &mut InFlightMap,
                                 routes: &mut Routes,
                                 hinted_hops: &mut [Option<NodeId>],
                                 hop_counts: &mut [u32],
                                 dead_until: &mut HashMap<SocketAddr, Instant>,
                                 unanswered: &mut u64| {
                    lines.conns.remove(&addr);
                    dead_until.insert(addr, Instant::now() + Duration::from_millis(50));
                    let lost: Vec<_> = in_flight
                        .iter()
                        .filter(|((a, _), _)| *a == addr)
                        .map(|(&k, _)| k)
                        .collect();
                    for k in lost {
                        if let Some((_, p, node_opt, addr_str)) = in_flight.remove(&k) {
                            let p_idx = p as usize;
                            hinted_hops[p_idx] = None;
                            hop_counts[p_idx] = 0;
                            routes.failed(p, node_opt, &addr_str);
                            *unanswered += 1;
                        }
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
                        let partition = placement.partition_of(key.as_bytes());
                        let p_idx = partition as usize;
                        let (node_opt, addr, addr_str) = resolve_partition_target(
                            &routes,
                            partition,
                            &seeds,
                            &mut hinted_hops[p_idx],
                            &mut hop_counts[p_idx],
                        );
                        let msg = load.message(&key, &mut idem);
                        pending.push_back((due, partition, node_opt, addr, addr_str, msg));
                        next = next.saturating_add(step);
                    }
                    let mut blocked_addrs: BTreeSet<SocketAddr> = BTreeSet::new();
                    let pending_len = pending.len();
                    for _ in 0..pending_len {
                        let Some((due, partition, node_opt, addr, addr_str, msg)) =
                            pending.pop_front()
                        else {
                            break;
                        };
                        if blocked_addrs.contains(&addr) {
                            pending.push_back((due, partition, node_opt, addr, addr_str, msg));
                            continue;
                        }
                        if dead_until
                            .get(&addr)
                            .is_some_and(|&until| Instant::now() < until)
                        {
                            let p_idx = partition as usize;
                            hinted_hops[p_idx] = None;
                            hop_counts[p_idx] = 0;
                            routes.failed(partition, node_opt, &addr_str);
                            unsent += 1;
                            continue;
                        }
                        match lines.send(addr, msg.clone(), |cand| {
                            in_flight.keys().any(|(a, _)| *a == cand)
                        }) {
                            Ok(request) => {
                                in_flight
                                    .insert((addr, request), (due, partition, node_opt, addr_str));
                            }
                            Err(e) if is_would_block_or_timeout(&e) => {
                                blocked_addrs.insert(addr);
                                pending.push_back((due, partition, node_opt, addr, addr_str, msg));
                            }
                            Err(_) => {
                                let p_idx = partition as usize;
                                hinted_hops[p_idx] = None;
                                hop_counts[p_idx] = 0;
                                routes.failed(partition, node_opt, &addr_str);
                                unsent += 1;
                                drop_conn(
                                    addr,
                                    &mut lines,
                                    &mut in_flight,
                                    &mut routes,
                                    &mut hinted_hops,
                                    &mut hop_counts,
                                    &mut dead_until,
                                    &mut unanswered,
                                );
                            }
                        }
                    }
                    for addr in lines.flush_all() {
                        drop_conn(
                            addr,
                            &mut lines,
                            &mut in_flight,
                            &mut routes,
                            &mut hinted_hops,
                            &mut hop_counts,
                            &mut dead_until,
                            &mut unanswered,
                        );
                    }
                    let addrs: Vec<SocketAddr> = lines.conns.keys().copied().collect();
                    let mut dead_addrs = Vec::new();
                    for addr in addrs {
                        while let Some(slot) = lines.conns.get_mut(&addr) {
                            let res = slot.client.try_recv();
                            match res {
                                Ok(Some(outbound)) => {
                                    let Some((due, partition, node_opt, addr_str)) =
                                        in_flight.remove(&(addr, outbound.request))
                                    else {
                                        continue;
                                    };
                                    let took = due.elapsed().as_nanos() as u64;
                                    let p_idx = partition as usize;
                                    let verified_node =
                                        node_opt.or_else(|| addr_to_node.get(&addr).copied());
                                    let why = match &outbound.reply {
                                        Reply::Accepted { .. } => {
                                            latency.record(took);
                                            ops += 1;
                                            routes.answered(partition, verified_node, &addr_str);
                                            hinted_hops[p_idx] = None;
                                            hop_counts[p_idx] = 0;
                                            continue;
                                        }
                                        Reply::Rejected { .. } => "Rejected".to_string(),
                                        Reply::Refused(refusal) => {
                                            if refusal.code == RefusalCode::NotLeader {
                                                let hop = apply_not_leader(
                                                    &mut routes,
                                                    &mut addr_to_node,
                                                    &mut tlv_seen,
                                                    &seeds,
                                                    partition,
                                                    verified_node,
                                                    addr,
                                                    &addr_str,
                                                    refusal,
                                                );
                                                if hop.is_some() && hop_counts[p_idx] < MAX_HOPS {
                                                    hinted_hops[p_idx] = hop;
                                                } else {
                                                    hinted_hops[p_idx] = None;
                                                    hop_counts[p_idx] = 0;
                                                }
                                            }
                                            format!("{:?}", refusal.code)
                                        }
                                        _ => "Other".to_string(),
                                    };
                                    refused_latency.record(took);
                                    failed += 1;
                                    *refused.entry(why).or_default() += 1;
                                }
                                Ok(None) => break,
                                Err(e) if is_would_block_or_timeout(&e) => break,
                                Err(_) => {
                                    dead_addrs.push(addr);
                                    break;
                                }
                            }
                        }
                    }
                    for addr in dead_addrs {
                        drop_conn(
                            addr,
                            &mut lines,
                            &mut in_flight,
                            &mut routes,
                            &mut hinted_hops,
                            &mut hop_counts,
                            &mut dead_until,
                            &mut unanswered,
                        );
                    }
                    if (next >= total_scheduled && pending.is_empty() && in_flight.is_empty())
                        || Instant::now() >= give_up
                    {
                        break;
                    }
                    if in_flight.is_empty() && pending.is_empty() && next < total_scheduled {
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
                unsent += pending.len() as u64 + unissued;
                unanswered += in_flight.len() as u64;
                if unsent > 0 {
                    failed += unsent;
                    *refused.entry("unsent".to_string()).or_default() += unsent;
                }
                if unanswered > 0 {
                    failed += unanswered;
                    *refused.entry("unanswered".to_string()).or_default() += unanswered;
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
        panic!("a drive open-loop thread exited before becoming ready");
    }
    let started = gate.release_start();
    if !gate.wait_all_done() {
        main_guard.disarm();
        for worker in workers {
            let _ = worker.join().expect("a benchmark thread panicked");
        }
        panic!("a drive open-loop thread exited before completing the run");
    }
    let elapsed = started.elapsed();
    gate.release_finish();
    main_guard.disarm();

    let mut report = Report {
        name: format!(
            "cluster open loop: a group of {} in separate processes, callers over the native \
             protocol, {rate}/s from {senders} threads, {load}",
            group.discovered_nodes().max(group.nodes.len())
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
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> Args {
        Args::from_words(words.iter().map(|w| w.to_string()))
    }

    #[test]
    fn the_cases_a_line_leaves_out_are_those_of_the_cluster_run() {
        assert_eq!(
            Cases::from_args(&args(&["drive"])),
            Cases {
                threads: 4,
                depth: 64,
                duration: Duration::from_secs(5),
                load: Load::deposits(10_000),
                rate: 100_000,
                rate_given: false,
            }
        );
        let cases = Cases::from_args(&args(&[
            "drive",
            "--threads",
            "16",
            "--depth",
            "1024",
            "--duration",
            "0.5",
            "--keys",
            "7",
            "--payload",
            "100",
            "--idem",
            "on",
        ]));
        assert_eq!((cases.threads, cases.depth), (16, 1024));
        assert_eq!(cases.duration, Duration::from_millis(500));
        assert_eq!(cases.given_rate(), None);
        assert_eq!(
            cases.load,
            Load {
                keys: 7,
                payload: 100,
                idem: true
            }
        );
        let open = Cases::from_args(&args(&["drive", "--rate", "4000"]));
        assert_eq!(open.given_rate(), Some(4000));
        let zero = Cases::from_args(&args(&["drive", "--rate", "0"]));
        assert_eq!(zero.given_rate(), None);
    }

    #[test]
    #[should_panic(expected = "two names for one option")]
    fn seconds_and_duration_together_are_refused() {
        Cases::from_args(&args(&["drive", "--seconds", "1", "--duration", "1"]));
    }

    #[test]
    fn the_driver_is_told_where_the_nodes_take_the_native_protocol() {
        let options = DriveOptions::from_args(&args(&[
            "drive",
            "--nodes",
            "127.0.0.1:7001,127.0.0.1:7002,127.0.0.1:7003",
            "--partitions",
            "2",
        ]));
        assert_eq!(options.partitions, 2);
        assert_eq!(
            options.nodes,
            [7001, 7002, 7003].map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
        );
        let options = DriveOptions::from_args(&args(&["drive", "--nodes", "127.0.0.1:7001"]));
        assert_eq!(options.partitions, 4);
    }

    #[test]
    #[should_panic(expected = "--nodes: the addresses")]
    fn a_driver_that_is_not_told_where_the_nodes_are_is_refused() {
        DriveOptions::from_args(&args(&["drive", "--partitions", "2"]));
    }

    #[test]
    fn a_refusal_sends_on_to_the_node_it_names_or_else_to_the_next() {
        assert_eq!(next_node(0, Some(2), 3), 2);
        assert_eq!(next_node(0, None, 3), 1);
        assert_eq!(next_node(2, None, 3), 0);
        // A node that names itself, or a node the group has none of, is
        // not believed.
        assert_eq!(next_node(1, Some(1), 3), 2);
        assert_eq!(next_node(1, Some(9), 3), 2);
        assert_eq!(next_node(0, Some(0), 1), 0);
    }

    #[test]
    fn a_caller_whose_node_cannot_be_reached_ends_and_counts_its_command_as_unanswered() {
        // A port that was free a moment ago: nothing listens there.
        let free = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free port");
        let group = RemoteGroup::new(vec![free], 1);
        let report = drive_loop(&group, 2, 4, &Load::deposits(5), Duration::from_millis(50));
        assert_eq!((report.ops, report.failed), (0, 2));
        assert_eq!(report.refused.get("unanswered"), Some(&2));
        assert!(
            report.name.starts_with(
                "cluster: a group of 1 in separate processes, callers over the native protocol, \
                 2 threads x 4 on their way, 5 keys"
            ),
            "{}",
            report.name
        );
    }

    #[test]
    fn each_caller_of_a_drive_loop_sends_however_late_it_first_runs() {
        // As in a group loop: a caller's clock starts when its thread first
        // runs, and its first command goes out at that instant, so even a
        // loop of a nanosecond sends from each of its 2 callers. Nothing
        // listens at the node's address, so each caller ends at its first
        // command, which counts as unanswered.
        let free = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free port");
        let group = RemoteGroup::new(vec![free], 1);
        let report = drive_loop(&group, 2, 4, &Load::deposits(5), Duration::from_nanos(1));
        assert_eq!((report.ops, report.failed), (0, 2), "{report}");
        assert_eq!(report.refused.get("unanswered"), Some(&2), "{report}");
    }

    #[test]
    fn apply_not_leader_learns_fleet_members_and_leader_from_single_seed_tlv() {
        use zr_core::RefusalRoute;

        let seed0 = SocketAddr::from(([127, 0, 0, 1], 7100));
        let node3 = SocketAddr::from(([127, 0, 0, 1], 7103));
        let node4 = SocketAddr::from(([127, 0, 0, 1], 7104));
        let node5 = SocketAddr::from(([127, 0, 0, 1], 7105));
        let seeds = vec![seed0];
        let mut routes = Routes::new(8, vec![seed0.to_string()]);
        let mut addr_to_node = HashMap::new();
        let mut tlv_seen = false;

        let refusal = Refusal::not_leader(Some(4), "not held")
            .with_partition(5)
            .with_route(
                RefusalRoute::default()
                    .with_address(node4.to_string())
                    .with_epoch(1)
                    .with_view(2)
                    .with_members(vec![
                        (3, node3.to_string()),
                        (4, node4.to_string()),
                        (5, node5.to_string()),
                    ])
                    .with_own(false),
            );

        let hop = apply_not_leader(
            &mut routes,
            &mut addr_to_node,
            &mut tlv_seen,
            &seeds,
            5,
            None,
            seed0,
            &seed0.to_string(),
            &refusal,
        );
        assert_eq!(hop, Some(4));
        assert!(tlv_seen);

        let mut hinted = hop;
        let mut hop_count = 0u32;
        let (target_node, target_addr, _) =
            resolve_partition_target(&routes, 5, &seeds, &mut hinted, &mut hop_count);
        assert_eq!(target_node, Some(4));
        assert_eq!(target_addr, node4);
        assert_eq!(hop_count, 1);
        assert!(hinted.is_none());
        assert_eq!(addr_to_node.get(&node3), Some(&3));
        assert_eq!(addr_to_node.get(&node4), Some(&4));
        assert_eq!(addr_to_node.get(&node5), Some(&5));
        let learned = routes.route(5).expect("route learned");
        assert_eq!(learned.leader(), Some(4));
        assert_eq!(learned.members(), &[3, 4, 5]);
        assert_eq!(learned.epoch(), 1);
    }

    #[test]
    fn apply_not_leader_follows_backup_hint_and_higher_epoch_move_tlv() {
        use zr_core::RefusalRoute;

        let seed0 = SocketAddr::from(([127, 0, 0, 1], 7200));
        let node1 = SocketAddr::from(([127, 0, 0, 1], 7201));
        let node2 = SocketAddr::from(([127, 0, 0, 1], 7202));
        let node5 = SocketAddr::from(([127, 0, 0, 1], 7205));
        let seeds = vec![seed0, node1, node2];
        let mut routes = Routes::new(4, seeds.iter().map(ToString::to_string).collect());
        let mut addr_to_node = HashMap::new();
        let mut tlv_seen = false;

        // Held-backup refusal without inline TLV redirects to leader 2 without
        // poisoning `addr_to_node` with unverified seed-index guesses.
        let backup_refusal = Refusal::not_leader(Some(2), "backup");
        let hop = apply_not_leader(
            &mut routes,
            &mut addr_to_node,
            &mut tlv_seen,
            &seeds,
            0,
            None,
            seed0,
            &seed0.to_string(),
            &backup_refusal,
        );
        assert_eq!(hop, Some(2));
        assert!(!tlv_seen);
        assert!(addr_to_node.is_empty());
        assert_eq!(routes.route(0).and_then(Route::view), Some(0));
        let (target_node, target_addr, _) = resolve_target(&routes, 0, &seeds);
        assert_eq!(target_node, Some(2));
        assert_eq!(target_addr, node2);

        // After a partition move to epoch 1 including new node 5, a relayed
        // RefusalRoute TLV replaces the earlier synthetic route.
        let move_refusal = Refusal::not_leader(Some(5), "moved")
            .with_partition(0)
            .with_route(
                RefusalRoute::default()
                    .with_address(node5.to_string())
                    .with_epoch(1)
                    .with_view(1)
                    .with_members(vec![
                        (1, node1.to_string()),
                        (2, node2.to_string()),
                        (5, node5.to_string()),
                    ])
                    .with_own(false),
            );
        let hop = apply_not_leader(
            &mut routes,
            &mut addr_to_node,
            &mut tlv_seen,
            &seeds,
            0,
            Some(2),
            node2,
            &node2.to_string(),
            &move_refusal,
        );
        assert_eq!(hop, Some(5));
        assert!(tlv_seen);
        let (target_node, target_addr, _) = resolve_target(&routes, 0, &seeds);
        assert_eq!(target_node, Some(5));
        assert_eq!(target_addr, node5);
        assert_eq!(addr_to_node.get(&node5), Some(&5));
    }

    #[test]
    fn apply_not_leader_guards_partition_mismatch_and_uses_leader_address_fallback() {
        use zr_core::RefusalRoute;

        let seed0 = SocketAddr::from(([127, 0, 0, 1], 7250));
        let node3 = SocketAddr::from(([127, 0, 0, 1], 7253));
        let node4 = SocketAddr::from(([127, 0, 0, 1], 7254));
        let seeds = vec![seed0];
        let mut routes = Routes::new(4, vec![seed0.to_string()]);
        let mut addr_to_node = HashMap::new();
        let mut tlv_seen = false;

        // Mismatched `refusal.partition` must not poison partition 1's route.
        let wrong_part = Refusal::not_leader(Some(4), "wrong part")
            .with_partition(3)
            .with_route(
                RefusalRoute::default()
                    .with_address(node4.to_string())
                    .with_epoch(5)
                    .with_view(2)
                    .with_members(vec![(4, node4.to_string())])
                    .with_own(false),
            );
        let hop = apply_not_leader(
            &mut routes,
            &mut addr_to_node,
            &mut tlv_seen,
            &seeds,
            1,
            None,
            seed0,
            &seed0.to_string(),
            &wrong_part,
        );
        assert!(hop.is_none());
        assert!(routes.route(1).is_none());
        assert!(addr_to_node.is_empty());

        // Leader listed with empty address in `rt.members` falls back to `rt.address`.
        let empty_leader_member = Refusal::not_leader(Some(4), "not held")
            .with_partition(1)
            .with_route(
                RefusalRoute::default()
                    .with_address(node4.to_string())
                    .with_epoch(2)
                    .with_view(1)
                    .with_members(vec![(3, node3.to_string()), (4, String::new())])
                    .with_own(false),
            );
        let hop = apply_not_leader(
            &mut routes,
            &mut addr_to_node,
            &mut tlv_seen,
            &seeds,
            1,
            None,
            seed0,
            &seed0.to_string(),
            &empty_leader_member,
        );
        assert_eq!(hop, Some(4));
        assert_eq!(addr_to_node.get(&node4), Some(&4));
        let (target_node, target_addr, _) = resolve_target(&routes, 1, &seeds);
        assert_eq!(target_node, Some(4));
        assert_eq!(target_addr, node4);

        // Once consecutive hinted hops reach MAX_HOPS, resolve_partition_target resets and
        // falls back cleanly to `Routes::target`.
        let mut hinted = Some(3u16);
        let mut hops = MAX_HOPS;
        let (fallback_node, fallback_addr, _) =
            resolve_partition_target(&routes, 1, &seeds, &mut hinted, &mut hops);
        assert_eq!(fallback_node, Some(4));
        assert_eq!(fallback_addr, node4);
        assert_eq!(hops, 0);
        assert!(hinted.is_none());
    }

    #[test]
    fn remote_group_reports_discovered_nodes_and_partition_route() {
        use zr_core::RefusalRoute;

        let seed0 = SocketAddr::from(([127, 0, 0, 1], 7300));
        let node3 = SocketAddr::from(([127, 0, 0, 1], 7303));
        let node4 = SocketAddr::from(([127, 0, 0, 1], 7304));
        let group = RemoteGroup::new(vec![seed0], 4);
        assert_eq!(group.nodes(), 1);
        assert_eq!(group.discovered_nodes(), 1);
        assert!(group.route(2).is_none());

        let refusal = Refusal::not_leader(Some(3), "not held")
            .with_partition(2)
            .with_route(
                RefusalRoute::default()
                    .with_address(node3.to_string())
                    .with_epoch(0)
                    .with_view(1)
                    .with_members(vec![(3, node3.to_string()), (4, node4.to_string())])
                    .with_own(false),
            );
        {
            let mut routes = group.routes.lock().unwrap_or_else(|e| e.into_inner());
            let mut map = group.addr_to_node.lock().unwrap_or_else(|e| e.into_inner());
            let mut tlv_seen = false;
            let _ = apply_not_leader(
                &mut routes,
                &mut map,
                &mut tlv_seen,
                &group.nodes,
                2,
                None,
                seed0,
                &seed0.to_string(),
                &refusal,
            );
            group.tlv_seen.store(tlv_seen, Ordering::Release);
        }

        assert_eq!(group.nodes(), 1);
        assert_eq!(group.discovered_nodes(), 3);
        let route = group.route(2).expect("learned partition 2 route");
        assert_eq!(route.leader(), Some(3));
        assert_eq!(route.members(), &[3, 4]);
    }
}
