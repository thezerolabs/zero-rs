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

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use zr_base::Histogram;
use zr_client::{Client, Message, RefusalCode, Reply, RequestId};
use zr_core::{PartitionRule, Partitioner, PlacementKeyError};

use crate::node::addresses;
use crate::{Args, ClientShare, KeyBuf, Load, ROUTING_SEED, Report, on_their_way_at_most};

/// How long the driver waits before it asks again which node is the
/// primary of a partition.
const READY_POLL: Duration = Duration::from_millis(5);

/// How long connecting to a node may take.
const CONNECT: Duration = Duration::from_secs(5);

/// How long a caller waits for a reply before it gives its connection up.
const REPLY_PATIENCE: Duration = Duration::from_secs(30);

/// The options that say what load the cases have: those of `cluster`, with
/// its defaults.
pub const CASE_OPTIONS: &[&str] = &[
    "threads", "depth", "seconds", "duration", "keys", "payload", "idem",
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
        }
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
/// sees it: where each node takes the native protocol, and which node the
/// commands of each partition go to now.
pub struct RemoteGroup {
    nodes: Arc<[SocketAddr]>,
    /// Where each key goes: as the nodes place it, with the bench's seed.
    placement: Partitioner,
    routes: Arc<[AtomicUsize]>,
}

impl RemoteGroup {
    /// A group of the nodes that take the native protocol at `nodes`, in
    /// the order of their numbers, each with `partitions` partitions under
    /// [`PartitionRule::WholeKey`]. Nothing is sent yet.
    pub fn new(nodes: Vec<SocketAddr>, partitions: u32) -> RemoteGroup {
        assert!(!nodes.is_empty(), "a group has one node or more");
        assert!(partitions > 0, "a node has one partition or more");
        RemoteGroup {
            nodes: nodes.into(),
            placement: Partitioner::new(partitions, ROUTING_SEED),
            routes: (0..partitions).map(|_| AtomicUsize::new(0)).collect(),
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
        Ok(RemoteGroup {
            nodes: nodes.into(),
            placement,
            routes: (0..partitions).map(|_| AtomicUsize::new(0)).collect(),
        })
    }

    /// How many nodes the group has.
    pub fn nodes(&self) -> usize {
        self.nodes.len()
    }

    /// Finds the primary of every partition, for at most `patience`, and
    /// sends each partition's commands there from then on. Returns the
    /// primary of each partition.
    ///
    /// The primary of a partition is found by asking: the balance of a key
    /// of that partition is asked of a node, which answers if it is the
    /// primary, and otherwise refuses and names the node it takes for the
    /// primary, which is asked next. A node that names none, or cannot be
    /// reached, sends the question on to the node after it (DX24007).
    pub fn wait_ready(&self, patience: Duration) -> io::Result<Vec<usize>> {
        let deadline = Instant::now() + patience;
        let mut clients: Vec<Option<Client>> = self.nodes.iter().map(|_| None).collect();
        let mut primaries = Vec::new();
        for (partition, route) in self.routes.iter().enumerate() {
            let key = (0u64..)
                .map(|i| format!("ready{i}"))
                .find(|key| self.placement.partition_of(key.as_bytes()) as usize == partition)
                .expect("some key falls in every partition");
            let mut node = route.load(Ordering::Relaxed);
            loop {
                match ask(&mut clients[node], &self.nodes[node], &key) {
                    Ok(Reply::Answer { .. }) => break,
                    Ok(Reply::Refused(refusal)) if refusal.code == RefusalCode::NotLeader => {
                        node = next_node(node, refusal.leader, self.nodes.len());
                    }
                    Ok(_) => node = (node + 1) % self.nodes.len(),
                    Err(_) => {
                        clients[node] = None;
                        node = (node + 1) % self.nodes.len();
                    }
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
}

/// Asks the node at `addr` for the balance of `key`, over the connection
/// in `client`, which is made if there is none.
fn ask(client: &mut Option<Client>, addr: &SocketAddr, key: &str) -> io::Result<Reply> {
    if client.is_none() {
        let mut made = Client::connect_timeout(addr, CONNECT)?;
        made.set_read_timeout(Some(CONNECT))?;
        *client = Some(made);
    }
    let client = client.as_mut().ok_or(io::ErrorKind::NotConnected)?;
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

/// The connections of one caller, one to each node it has sent to.
struct Lines {
    nodes: Arc<[SocketAddr]>,
    clients: Vec<Option<Client>>,
    /// The replies of each node that were read while the caller waited for
    /// the reply to a command it sent earlier.
    early: Vec<HashMap<RequestId, Reply>>,
    /// How many replies a connection may hold for the caller.
    depth: usize,
}

impl Lines {
    fn new(nodes: Arc<[SocketAddr]>, depth: usize) -> Lines {
        Lines {
            clients: nodes.iter().map(|_| None).collect(),
            early: nodes.iter().map(|_| HashMap::new()).collect(),
            nodes,
            depth,
        }
    }

    /// Queues `message` for `node`, on a connection that is made if the
    /// caller has none to that node. It goes out when the caller next
    /// waits for a reply.
    fn send(&mut self, node: usize, message: Message) -> io::Result<RequestId> {
        if self.clients[node].is_none() {
            let mut made = Client::connect_timeout(&self.nodes[node], CONNECT)?;
            made.set_read_timeout(Some(REPLY_PATIENCE))?;
            made.set_max_queued(self.depth.max(1) + 1024);
            // What is queued goes out in one write when the caller next
            // waits for a reply.
            made.set_autoflush(false);
            self.clients[node] = Some(made);
        }
        self.clients[node]
            .as_mut()
            .ok_or(io::ErrorKind::NotConnected)?
            .send(message)
    }

    /// The reply of `node` to `request`, which is waited for unless it has
    /// been read already.
    fn reply(&mut self, node: usize, request: RequestId) -> io::Result<Reply> {
        if let Some(reply) = self.early[node].remove(&request) {
            return Ok(reply);
        }
        loop {
            // Before the caller sleeps on one node, what it has queued for
            // the others is sent.
            for (other, client) in self.clients.iter_mut().enumerate() {
                if other != node
                    && let Some(client) = client
                    && client.unsent() > 0
                {
                    match client.flush() {
                        // Replies of that node have to be taken first: the
                        // caller comes to them in their turn.
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        flushed => flushed?,
                    }
                }
            }
            let client = self.clients[node]
                .as_mut()
                .ok_or(io::ErrorKind::NotConnected)?;
            let outbound = client.recv()?;
            if outbound.request == request {
                return Ok(outbound.reply);
            }
            self.early[node].insert(outbound.request, outbound.reply);
        }
    }
}

/// One caller of [`drive_loop`]: keeps `depth` commands on their way, and
/// never less than one, for `duration` from when its thread first runs,
/// and then waits for the last of them, as a caller of `cluster` does. Its
/// first commands go out at that instant.
///
/// A command is timed from just before it is made and queued to just after
/// the caller takes its reply, and the replies are taken in the order in
/// which the commands were sent. A connection that cannot be made, or that
/// fails, ends the caller: what it had on its way then counts as failed,
/// as `unanswered`.
fn caller(
    mut lines: Lines,
    routes: &[AtomicUsize],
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
    let (mut ops, mut failed) = (0u64, 0u64);
    let mut refused = BTreeMap::new();
    let mut next = thread as u64 * 1_000_003;
    let mut idem = load.idem_keys();
    let mut waiting: VecDeque<(Instant, usize, usize, RequestId)> = VecDeque::new();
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
                let partition = placement.partition_of(key.as_bytes()) as usize;
                let node = routes[partition].load(Ordering::Relaxed);
                match lines.send(node, load.message(&key, &mut idem)) {
                    Ok(request) => waiting.push_back((sent, partition, node, request)),
                    Err(_) => {
                        unanswered += 1;
                        break 'run;
                    }
                }
            }
        }
        let Some((sent, partition, node, request)) = waiting.pop_front() else {
            break;
        };
        let Ok(reply) = lines.reply(node, request) else {
            unanswered += 1;
            break;
        };
        latency.record(sent.elapsed().as_nanos() as u64);
        ops += 1;
        let why = match &reply {
            Reply::Accepted { .. } => continue,
            Reply::Rejected { .. } => "Rejected".to_string(),
            Reply::Refused(refusal) => {
                if refusal.code == RefusalCode::NotLeader {
                    // Only the first to hear it moves the partition on.
                    let _ = routes[partition].compare_exchange(
                        node,
                        next_node(node, refusal.leader, lines.nodes.len()),
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                }
                format!("{:?}", refusal.code)
            }
            _ => "Other".to_string(),
        };
        failed += 1;
        *refused.entry(why).or_default() += 1;
    }
    unanswered += waiting.len() as u64;
    if unanswered > 0 {
        failed += unanswered;
        *refused.entry("unanswered".to_string()).or_default() += unanswered;
    }
    (ops, failed, latency, refused)
}

/// Keeps `depth` commands of `load` on their way from each of `threads`
/// threads for `duration`, as [`group_loop`](crate::group_loop) does,
/// against a group whose nodes are other processes: each caller has a
/// connection of its own to each node it sends to, and sends each command
/// to the node that is the primary of its partition.
///
/// A command refused with `NotLeader` counts as failed, and sends the
/// partition's next commands to the node the refusal names, or to the next
/// node when it names none. Such a command, and one that was not answered,
/// may have been carried out all the same.
///
/// As in a group loop, each caller's clock starts when its thread first
/// runs, before it connects, and its first commands go out at that instant:
/// a caller that a busy machine runs late still sends for `duration`, and a
/// loop of any duration above zero sends at least `depth` commands from
/// each caller, or ends it at a connection that cannot be made. The
/// report's time runs from the call to the last answer.
pub fn drive_loop(
    group: &RemoteGroup,
    threads: usize,
    depth: usize,
    load: &Load,
    duration: Duration,
) -> Report {
    let load = *load;
    let started = Instant::now();
    let workers: Vec<_> = (0..threads.max(1))
        .map(|t| {
            let lines = Lines::new(group.nodes.clone(), depth);
            let routes = group.routes.clone();
            let placement = group.placement;
            std::thread::spawn(move || caller(lines, &routes, placement, t, depth, load, duration))
        })
        .collect();
    let mut report = Report {
        name: format!(
            "cluster: a group of {} in separate processes, callers over the native protocol, \
             {threads} threads x {depth} on their way, {load}",
            group.nodes.len()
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
        assert_eq!(
            cases.load,
            Load {
                keys: 7,
                payload: 100,
                idem: true
            }
        );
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
}
