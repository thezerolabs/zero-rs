//! Latency and throughput benchmarks for zero-rs.
//!
//! Three ways to load the engine, each reporting latency percentiles and
//! the rate it reached:
//!
//! - **closed loop**: each of `threads` callers keeps `depth` commands on
//!   their way and sends the next as soon as one is answered. This finds the
//!   most the engine does, and the latency at that load.
//! - **open loop**: commands are sent at a fixed rate whatever happens, and
//!   each latency is measured from when its command was due, not from when
//!   it was sent, so a stall is counted against every command it delays.
//! - **network**: `clients` connections of the native protocol, each with
//!   one command on its way, against a server on the loopback interface.
//! - **h3**: the same over HTTP/3, each command a POST.
//! - **cluster**: the closed loop against a replication group of three
//!   nodes on this machine, whose replicas talk over TCP on the loopback
//!   interface ([`LocalGroup`], [`group_loop`]).
//!
//! A group whose replicas are separate processes, on one machine or on
//! several, is made of [`node`]s that an operator starts. The cases of
//! `cluster` are run against such a group by callers that reach it over
//! the native protocol ([`drive`]), or by callers in the process of the
//! node that is the primary. What the links between two nodes take of a
//! latency, with no runtime behind them, is measured by [`link`].
//!
//! What one held connection costs a server in resident memory is measured
//! by [`connections`]: a server in a process of its own, and a holder that
//! opens connections to it and reads what the system says of that process.
//!
//! Beside these, [`compare`] is the zero-rs driver of one load shape that
//! is written out for any system, so that their figures can be set side by
//! side.
//!
//! A latency runs from just before the caller hands its command over to
//! just after it has taken the answer; in the open loop it runs from when
//! the command was due. Whatever the caller does in between to hand the
//! command over is in that command's latency (DX10001). Each run prints the
//! mean and the number of its latencies beside the percentiles, and the
//! mean latency times the rate ([`Report::on_their_way`]), which shows
//! whether the clock covers the whole of each call (DX10002).
//!
//! Every command is a deposit of 1 into the sample ledger, spread over
//! `keys` keys, unless the run's [`Load`] says otherwise: it can give each
//! command a payload and an idempotency key, and [`Listeners`] subscribes
//! to the keys. Left alone, the load is the one every figure from before
//! there was a choice was measured with (DX10004).

#![forbid(unsafe_code)]

pub mod blob;
mod cluster;
pub mod compare;
pub mod connections;
pub mod drive;
mod h3;
pub mod link;
mod load;
pub mod node;
mod options;
pub mod rdma_pingpong;
pub mod store_write;
pub mod view;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use zr_base::Histogram;
use zr_client::{Client, Reply, RequestId};
use zr_core::RoutingSeed;
use zr_runtime::{Call, Handle, Outcome};
use zr_testkit::Ledger;

use load::IdemKeys;

pub use cluster::{ClusterStore, LocalGroup, REPLICAS, Wire, group_loop};
pub use load::{Counted, Listeners, Load};
pub use options::{NetworkLink, Options, Placement};

/// The routing seed of the bench's runtimes and groups. Fixed, so that every
/// node, each in a process of its own, places keys alike, and a process that
/// drives them sends each command to its partition's node; a key is placed
/// with the keyed hash, as a directory of the operating system places it.
pub const ROUTING_SEED: RoutingSeed = RoutingSeed::from_bytes(*b"zero-rs bench 01");

/// What one run measured.
pub struct Report {
    /// What was run.
    pub name: String,
    /// Commands answered.
    pub ops: u64,
    /// Commands that were refused or rejected.
    pub failed: u64,
    /// The commands that were not accepted, counted by the reason: the
    /// refusal code, or `Rejected`. Empty where the reason is not known.
    pub refused: BTreeMap<String, u64>,
    /// How long the run took.
    pub elapsed: Duration,
    /// Latencies, in nanoseconds.
    pub latency: Histogram,
    /// The most commands the run has on their way at a time: its callers
    /// times what each keeps on its way. `None` for the open loop, which
    /// sends at its rate however many are on their way.
    pub at_most: Option<u64>,
}

impl Report {
    /// Commands answered per second.
    pub fn rate(&self) -> f64 {
        self.ops as f64 / self.elapsed.as_secs_f64().max(1e-9)
    }

    /// The mean latency, in seconds, times the commands answered per
    /// second: how many commands were on their way at a time, on average
    /// over the run, as the clock saw them.
    ///
    /// A run that keeps a number of commands on their way cannot show more
    /// than that number ([`Report::at_most`]), since each of its clocks
    /// runs only while its command is on its way. It shows less by what the
    /// callers spend outside their clocks. One caller with one command at a
    /// time has nothing else to do, so it shows a little under 1; a figure
    /// far under 1 there says the clock leaves out part of each call
    /// (DX10002).
    pub fn on_their_way(&self) -> f64 {
        self.latency.mean() / 1e9 * self.rate()
    }
}

fn micros(nanos: u64) -> f64 {
    nanos as f64 / 1000.0
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let h = &self.latency;
        writeln!(f, "{}", self.name)?;
        write!(
            f,
            "  {} commands in {:.2} s: {:.0}/s, {} failed",
            self.ops,
            self.elapsed.as_secs_f64(),
            self.rate(),
            self.failed
        )?;
        if !self.refused.is_empty() {
            let why: Vec<String> = self
                .refused
                .iter()
                .map(|(reason, n)| format!("{reason} {n}"))
                .collect();
            write!(f, " ({})", why.join(", "))?;
        }
        writeln!(f)?;
        writeln!(
            f,
            "  latency µs: min {:.1}  p50 {:.1}  p90 {:.1}  p99 {:.1}  p99.9 {:.1}  p99.99 {:.1}  \
             max {:.1}  mean {:.1}  samples {}",
            micros(h.min()),
            micros(h.quantile(0.5)),
            micros(h.quantile(0.9)),
            micros(h.quantile(0.99)),
            micros(h.quantile(0.999)),
            micros(h.quantile(0.9999)),
            micros(h.max()),
            h.mean() / 1000.0,
            h.count(),
        )?;
        write!(
            f,
            "  mean latency x rate: {:.3} commands on their way at a time",
            self.on_their_way()
        )?;
        if let Some(at_most) = self.at_most {
            write!(f, ", of at most {at_most}")?;
        }
        Ok(())
    }
}

/// A key of the benchmark, `k` and a number below `keys`, written on the
/// stack: making one allocates nothing and does not go through `std::fmt`,
/// so what is measured is the runtime (D253).
struct KeyBuf {
    bytes: [u8; 21],
    start: usize,
}

impl KeyBuf {
    fn new(i: u64, keys: u64) -> KeyBuf {
        let mut n = i % keys.max(1);
        let mut bytes = [0; 21];
        let mut start = bytes.len();
        loop {
            start -= 1;
            bytes[start] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        start -= 1;
        bytes[start] = b'k';
        KeyBuf { bytes, start }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[self.start..]
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).expect("a key is ASCII")
    }
}

fn accepted(outcome: &Outcome<Ledger>) -> bool {
    matches!(outcome, Outcome::Accepted { .. })
}

/// Counts an outcome that was not an acceptance under its reason.
fn tally(outcome: &Outcome<Ledger>, refused: &mut BTreeMap<String, u64>) {
    let why = match outcome {
        Outcome::Refused(refusal) => format!("{:?}", refusal.code),
        Outcome::Rejected(_) => "Rejected".to_string(),
        _ => "Other".to_string(),
    };
    *refused.entry(why).or_default() += 1;
}

/// What one caller or client of a run measured: commands answered, commands
/// that failed, latencies, and why commands failed where that is known.
type ClientShare = (u64, u64, Histogram, BTreeMap<String, u64>);

/// One caller of a closed loop: keeps `depth` commands on their way, and
/// never less than one, until `deadline`, and then waits for the last of
/// them.
///
/// `submit` sends the next command, and returns the call with whatever
/// `answered` is to be told of the command when its outcome is taken. A
/// command is timed from just before `submit` is called to just after its
/// outcome is taken.
///
/// The caller's first look at the clock is taken to read `now`: a caller
/// whose clock started at `now` sends its first commands whenever it gets
/// to them, if `deadline` is after `now`.
fn keep_on_their_way_from<S>(
    depth: usize,
    mut now: Instant,
    deadline: Instant,
    mut submit: impl FnMut() -> (S, Call<Outcome<Ledger>>),
    mut answered: impl FnMut(S, &Outcome<Ledger>),
) -> ClientShare {
    let mut latency = Histogram::new();
    let (mut ops, mut failed) = (0u64, 0u64);
    let mut refused = BTreeMap::new();
    let mut waiting: VecDeque<(Instant, S, Call<Outcome<Ledger>>)> = VecDeque::new();
    loop {
        if now < deadline {
            while waiting.len() < depth.max(1) {
                // The clock starts before the command is handed over: what
                // the handing over takes is part of what the caller waits
                // for (DX10001).
                let sent = Instant::now();
                let (about, call) = submit();
                waiting.push_back((sent, about, call));
            }
        }
        let Some((sent, about, call)) = waiting.pop_front() else {
            break;
        };
        let outcome = call.wait();
        latency.record(sent.elapsed().as_nanos() as u64);
        ops += 1;
        if !accepted(&outcome) {
            failed += 1;
            tally(&outcome, &mut refused);
        }
        answered(about, &outcome);
        now = Instant::now();
    }
    (ops, failed, latency, refused)
}

/// The most commands that `callers` callers have on their way when each
/// keeps `depth`, and neither is less than one.
fn on_their_way_at_most(callers: usize, depth: usize) -> u64 {
    callers.max(1) as u64 * depth.max(1) as u64
}

/// Keeps `depth` commands of `load` on their way from each of `threads`
/// threads for `duration`.
///
/// Each thread's clock starts when the thread first runs, and its first
/// commands go out at that instant: a thread that a busy machine runs late
/// still sends for `duration`, and a loop of any duration above zero sends
/// at least `depth` commands from each thread. The report's time runs from
/// the call to the last answer.
pub fn closed_loop(
    handle: &Handle<Ledger>,
    threads: usize,
    depth: usize,
    load: &Load,
    duration: Duration,
) -> Report {
    let load = *load;
    let started = Instant::now();
    let workers: Vec<_> = (0..threads.max(1))
        .map(|t| {
            let handle = handle.clone();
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
                        ((), load.send(&handle, &key, &mut idem))
                    },
                    |(), _| {},
                )
            })
        })
        .collect();
    let mut report = Report {
        name: format!("closed loop: {threads} threads x {depth} on their way, {load}"),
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

/// How long [`Caller::warm_up`] goes on once it has sent a command to every
/// key. A follower applies what its partition decided a little later, and
/// once it has caught up it idles for a millisecond at most.
const WARM_AFTER_KEYS: Duration = Duration::from_millis(500);

/// One caller that keeps `depth` commands on their way from the thread that
/// drives it, for counting allocations (D252).
///
/// Once made, it allocates nothing of its own: its queue is made at once,
/// its keys are written on the stack, and it keeps no latencies. So once
/// [`Caller::warm_up`] has run on the thread that counts, a count taken
/// around [`Caller::run`] is the runtime's alone. A load with a payload is
/// the exception: each command's payload is an allocation of the caller's.
pub struct Caller {
    handle: Handle<Ledger>,
    depth: usize,
    load: Load,
    idem: IdemKeys,
    next: u64,
    waiting: VecDeque<Call<Outcome<Ledger>>>,
}

impl Caller {
    /// A caller of the commands of `load`.
    pub fn new(handle: &Handle<Ledger>, depth: usize, load: &Load) -> Caller {
        let depth = depth.max(1);
        Caller {
            handle: handle.clone(),
            depth,
            load: *load,
            idem: load.idem_keys(),
            next: 0,
            waiting: VecDeque::with_capacity(depth),
        }
    }

    /// Readies the runtime and this thread for the load: sends a command to
    /// every key, so that each account is open, and goes on for half a
    /// second more, so that the follower has opened them too and every
    /// buffer has grown to what the load needs. With many keys on a slow
    /// disk, this takes a while.
    pub fn warm_up(&mut self) {
        self.send(self.load.keys, None);
        self.send(u64::MAX, Some(Instant::now() + WARM_AFTER_KEYS));
    }

    /// Keeps the commands going for `duration`, and waits for the last of
    /// them. Returns how many were answered, and how many of those were not
    /// accepted.
    pub fn run(&mut self, duration: Duration) -> (u64, u64) {
        self.send(u64::MAX, Some(Instant::now() + duration))
    }

    /// Sends to key after key until `count` commands have been sent or
    /// `until` has passed, and waits for the last of them.
    fn send(&mut self, count: u64, until: Option<Instant>) -> (u64, u64) {
        let (mut sent, mut failed) = (0, 0);
        loop {
            while sent < count
                && self.waiting.len() < self.depth
                && until.is_none_or(|until| Instant::now() < until)
            {
                self.next += 1;
                let key = KeyBuf::new(self.next, self.load.keys);
                let call = self.load.send(&self.handle, &key, &mut self.idem);
                self.waiting.push_back(call);
                sent += 1;
            }
            let Some(call) = self.waiting.pop_front() else {
                return (sent, failed);
            };
            if !accepted(&call.wait()) {
                failed += 1;
            }
        }
    }
}

/// Sends `rate` commands of `load` a second for `duration`, measuring each
/// from when it was due.
///
/// The commands are dealt in turn to `senders` threads, each of which sends
/// its share when it is due and takes the answers to it. One thread cannot
/// send a million commands a second on every machine, and an open loop
/// whose own sending falls behind measures the sender (D245).
pub fn open_loop(
    handle: &Handle<Ledger>,
    rate: u64,
    load: &Load,
    duration: Duration,
    senders: usize,
) -> Report {
    let load = *load;
    let senders = senders.max(1);
    let started = Instant::now();
    let shares: Vec<Share> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..senders)
            .map(|first| {
                let handle = handle.clone();
                let plan = Plan {
                    rate,
                    load,
                    started,
                    deadline: started + duration,
                    first: first as u64,
                    every: senders as u64,
                };
                scope.spawn(move || send_share(&handle, plan))
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().expect("a sending thread panicked"))
            .collect()
    });
    let mut report = Report {
        name: if senders == 1 {
            format!("open loop: {rate}/s, {load}")
        } else {
            format!("open loop: {rate}/s from {senders} threads, {load}")
        },
        ops: 0,
        failed: 0,
        refused: BTreeMap::new(),
        elapsed: Duration::ZERO,
        latency: Histogram::new(),
        at_most: None,
    };
    for share in shares {
        report.ops += share.ops;
        report.failed += share.failed;
        for (why, n) in share.refused {
            *report.refused.entry(why).or_default() += n;
        }
        report.latency.merge(&share.latency);
        report.elapsed = report.elapsed.max(share.done.duration_since(started));
    }
    report
}

/// What one thread of the open loop sends: commands `first`,
/// `first + every`, `first + 2 * every` and so on, each due at its place in
/// a schedule of `rate` a second from `started`.
#[derive(Clone, Copy)]
struct Plan {
    rate: u64,
    load: Load,
    started: Instant,
    deadline: Instant,
    first: u64,
    every: u64,
}

/// What one thread of the open loop measured, and when it took its last
/// answer.
struct Share {
    ops: u64,
    failed: u64,
    refused: BTreeMap<String, u64>,
    latency: Histogram,
    done: Instant,
}

/// Sends one thread's share of the open loop and takes its answers.
fn send_share(handle: &Handle<Ledger>, plan: Plan) -> Share {
    let rate = plan.rate.max(1);
    let due_at =
        |n: u64| plan.started + Duration::from_nanos(n.saturating_mul(1_000_000_000) / rate);
    let mut latency = Histogram::new();
    let (mut ops, mut failed) = (0u64, 0u64);
    let mut refused = BTreeMap::new();
    // Answers come back in order within a partition, so the calls of each
    // partition wait in a queue of their own and only its front is looked
    // at: a pass costs the same however many calls are waiting, and the
    // sender does not fall behind its rate when the engine does. A call
    // answered at once, as a refusal at the door is, is taken at once. A
    // refusal from the engine may overtake the commands ahead of it (D158);
    // it is then taken with them, so its time is counted as if it had
    // waited, which only overstates it.
    let mut waiting: Vec<VecDeque<(Instant, Call<Outcome<Ledger>>)>> =
        (0..handle.partitions()).map(|_| VecDeque::new()).collect();
    let mut outstanding = 0usize;
    let mut finish = |was_due: Instant, call: Call<Outcome<Ledger>>| {
        let outcome = call.wait();
        latency.record(was_due.elapsed().as_nanos() as u64);
        ops += 1;
        if !accepted(&outcome) {
            failed += 1;
            tally(&outcome, &mut refused);
        }
    };
    let mut idem = plan.load.idem_keys();
    let mut next = plan.first;
    let mut due = due_at(next);
    loop {
        let now = Instant::now();
        while due <= now && due < plan.deadline {
            // Numbered from 1, as the single sender numbered them.
            let key = KeyBuf::new(next + 1, plan.load.keys);
            let partition = handle.partition_of(key.as_bytes()) as usize;
            let call = plan.load.send(handle, &key, &mut idem);
            if call.is_ready() {
                finish(due, call);
            } else {
                waiting[partition].push_back((due, call));
                outstanding += 1;
            }
            next += plan.every;
            due = due_at(next);
        }
        for queue in &mut waiting {
            while queue.front().is_some_and(|(_, call)| call.is_ready()) {
                let (was_due, call) = queue.pop_front().expect("the front is there");
                outstanding -= 1;
                finish(was_due, call);
            }
        }
        if due >= plan.deadline && outstanding == 0 {
            break;
        }
        std::hint::spin_loop();
    }
    Share {
        ops,
        failed,
        refused,
        latency,
        done: Instant::now(),
    }
}

/// Runs `clients` native-protocol connections against `addr` for
/// `duration`, each keeping `depth` commands of `load` on their way, and
/// never less than one.
///
/// With `batch` 0, each command goes in a frame of its own. Otherwise the
/// commands go `batch` to a frame, as one batch, and a client sends a batch
/// only once all of it fits under `depth`; a batch is never larger than
/// `depth`.
///
/// One command at a time without batches is the loop this run has always
/// been: each command waits for its reply before the next is sent, and a
/// command that fails ends the client's run.
///
/// Otherwise a command is timed from when it is handed to the client to
/// when its reply is taken, and the commands still on their way when the
/// time is up are waited for. A command that gets no reply, because the
/// connection failed, counts as failed, under `unanswered`, and not as
/// answered (D267).
///
/// Each client's clock starts when its thread first runs, before it
/// connects, and its first commands go out at that instant: a client that
/// a busy machine runs late still sends for `duration`, and a run of any
/// duration above zero sends from each client as many commands as `depth`
/// holds, in whole batches when it sends batches. The report's time runs
/// from the call to the last answer.
#[derive(Clone)]
enum NetworkTarget {
    Tcp(SocketAddr),
    Shm(PathBuf),
}

impl NetworkTarget {
    fn label(&self) -> &'static str {
        match self {
            NetworkTarget::Tcp(_) => "network",
            NetworkTarget::Shm(_) => "network (shm)",
        }
    }

    fn connect(&self) -> Client {
        match self {
            NetworkTarget::Tcp(addr) => Client::connect(addr).expect("could not connect"),
            NetworkTarget::Shm(path) => {
                Client::connect_shm(path).expect("could not connect over shared memory")
            }
        }
    }
}

pub fn network(
    addr: SocketAddr,
    clients: usize,
    load: &Load,
    duration: Duration,
    depth: usize,
    batch: usize,
) -> Report {
    network_over(
        NetworkTarget::Tcp(addr),
        clients,
        load,
        duration,
        depth,
        batch,
    )
}

/// Runs `clients` native clients over a local Unix-socket shared-memory ring
/// pair at `path`, matching [`network`] in load shape and reporting.
pub fn network_shm(
    path: &Path,
    clients: usize,
    load: &Load,
    duration: Duration,
    depth: usize,
    batch: usize,
) -> Report {
    network_over(
        NetworkTarget::Shm(path.to_path_buf()),
        clients,
        load,
        duration,
        depth,
        batch,
    )
}

fn network_over(
    target: NetworkTarget,
    clients: usize,
    load: &Load,
    duration: Duration,
    depth: usize,
    batch: usize,
) -> Report {
    let label = target.label();
    let load = *load;
    let depth = depth.max(1);
    let batch = batch.min(depth);
    let started = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let workers: Vec<_> = (0..clients.max(1))
        .map(|c| {
            let stop = stop.clone();
            let target = target.clone();
            let first = c as u64 * 1_000_003;
            std::thread::spawn(move || {
                if depth == 1 && batch == 0 {
                    one_at_a_time(&target, first, load, duration, &stop)
                } else {
                    pipelined(&target, first, load, duration, &stop, depth, batch)
                }
            })
        })
        .collect();
    let name = if depth == 1 && batch == 0 {
        format!("{label}: {clients} native clients, one command each on its way, {load}")
    } else if batch == 0 {
        format!("{label}: {clients} native clients, {depth} commands each on their way, {load}")
    } else {
        format!(
            "{label}: {clients} native clients, {depth} commands each on their way \
             in batches of {batch}, {load}"
        )
    };
    let mut report = Report {
        name,
        ops: 0,
        failed: 0,
        refused: BTreeMap::new(),
        elapsed: Duration::ZERO,
        latency: Histogram::new(),
        at_most: Some(on_their_way_at_most(clients, depth)),
    };
    for worker in workers {
        let (ops, failed, latency, refused) = worker.join().expect("a client thread panicked");
        report.ops += ops;
        report.failed += failed;
        report.latency.merge(&latency);
        for (why, n) in refused {
            *report.refused.entry(why).or_default() += n;
        }
    }
    stop.store(true, Ordering::Relaxed);
    report.elapsed = started.elapsed();
    report
}

/// One client of [`network`] or [`network_shm`] with one command at a time on
/// its way, for `duration` from when its thread first runs.
fn one_at_a_time(
    target: &NetworkTarget,
    mut next: u64,
    load: Load,
    duration: Duration,
    stop: &AtomicBool,
) -> ClientShare {
    // The first look at the clock is this one, so that the first command
    // goes out however late the thread runs or the connection is made.
    let mut now = Instant::now();
    let deadline = now + duration;
    let mut latency = Histogram::new();
    let (mut ops, mut failed) = (0u64, 0u64);
    let mut idem = load.idem_keys();
    let mut client = target.connect();
    client
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("timeout");
    while now < deadline && !stop.load(Ordering::Relaxed) {
        next += 1;
        let sent = Instant::now();
        let message = load.message(&KeyBuf::new(next, load.keys), &mut idem);
        let reply = client.call(message);
        latency.record(sent.elapsed().as_nanos() as u64);
        ops += 1;
        match reply {
            Ok(Reply::Accepted { .. }) => {}
            Ok(_) => failed += 1,
            Err(_) => {
                failed += 1;
                break;
            }
        }
        now = Instant::now();
    }
    (ops, failed, latency, BTreeMap::new())
}

/// One client of [`network`] or [`network_shm`] that keeps `depth` commands on
/// their way, in batches of `batch` unless that is 0, for `duration` from when
/// its thread first runs.
fn pipelined(
    target: &NetworkTarget,
    mut next: u64,
    load: Load,
    duration: Duration,
    stop: &AtomicBool,
    depth: usize,
    batch: usize,
) -> ClientShare {
    // The first look at the clock is this one, so that the first commands
    // go out however late the thread runs or the connection is made.
    let began = Instant::now();
    let deadline = began + duration;
    let mut first = Some(began);
    let mut latency = Histogram::new();
    let (mut ops, mut failed) = (0u64, 0u64);
    let mut refused = BTreeMap::new();
    let mut client = target.connect();
    client
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("timeout");
    // What is queued goes out in one write when the client next waits for
    // a reply.
    client.set_autoflush(false);
    let mut pipeline = client.pipeline(depth);
    let mut idem = load.idem_keys();
    let mut command = |n: u64| load.message(&KeyBuf::new(n, load.keys), &mut idem);
    // When each command on its way was handed to the client.
    let mut sent: HashMap<RequestId, Instant> = HashMap::with_capacity(depth);
    let mut messages = Vec::with_capacity(batch);
    let mut sending = true;
    'run: loop {
        sending = sending
            && first.take().unwrap_or_else(Instant::now) < deadline
            && !stop.load(Ordering::Relaxed);
        if sending && batch == 0 {
            while pipeline.in_flight() < depth {
                next += 1;
                let at = Instant::now();
                match pipeline.send(command(next)) {
                    Ok(request) => {
                        sent.insert(request, at);
                    }
                    Err(_) => break 'run,
                }
            }
        } else if sending {
            while pipeline.in_flight() + batch <= depth {
                messages.clear();
                for _ in 0..batch {
                    next += 1;
                    messages.push(command(next));
                }
                let at = Instant::now();
                if pipeline.send_batch(&mut messages).is_err() {
                    break 'run;
                }
                for message in &messages {
                    sent.insert(message.request, at);
                }
            }
        }
        if sent.is_empty() {
            break;
        }
        let Ok(outbound) = pipeline.recv() else {
            break;
        };
        let Some(at) = sent.remove(&outbound.request) else {
            continue;
        };
        latency.record(at.elapsed().as_nanos() as u64);
        ops += 1;
        let why = match outbound.reply {
            Reply::Accepted { .. } => continue,
            Reply::Rejected { .. } => "Rejected".to_string(),
            Reply::Refused(refusal) => format!("{:?}", refusal.code),
            _ => "Other".to_string(),
        };
        failed += 1;
        *refused.entry(why).or_default() += 1;
    }
    if !sent.is_empty() {
        failed += sent.len() as u64;
        *refused.entry("unanswered".to_string()).or_default() += sent.len() as u64;
    }
    (ops, failed, latency, refused)
}

/// Runs `clients` HTTP/3 connections against `addr`, each with one request
/// on its way, for `duration`. Each request is a command of `load`, sent as
/// a POST, with its idempotency key, where it has one, in the
/// `idempotency-key` field. The server must take the name `localhost`; its
/// certificate is not checked.
///
/// Each client's clock starts when its thread first runs, before it
/// connects, and its first request goes out at that instant: a client that
/// a busy machine runs late still sends for `duration`, and a run of any
/// duration above zero sends at least one request from each client. The
/// report's time runs from the call to the last answer.
pub fn h3(addr: SocketAddr, clients: usize, load: &Load, duration: Duration) -> Report {
    let load = *load;
    let started = Instant::now();
    let workers: Vec<_> = (0..clients.max(1))
        .map(|c| {
            std::thread::spawn(move || {
                // The first look at the clock is this one, so that the
                // first request goes out however late the thread runs or
                // the connection is made.
                let mut now = Instant::now();
                let deadline = now + duration;
                let mut latency = Histogram::new();
                let (mut ops, mut failed) = (0u64, 0u64);
                let mut client =
                    h3::H3Client::connect(addr, c as u8).expect("could not connect over HTTP/3");
                let mut next = c as u64 * 1_000_003;
                let mut idem = load.idem_keys();
                let body = load.body();
                while now < deadline {
                    next += 1;
                    let path = format!(
                        "/c/{}?key={}",
                        load.name(),
                        KeyBuf::new(next, load.keys).as_str()
                    );
                    let sent = Instant::now();
                    let status = client.post(&path, &body, idem.next_key());
                    latency.record(sent.elapsed().as_nanos() as u64);
                    ops += 1;
                    match status {
                        Ok(200) => {}
                        Ok(_) => failed += 1,
                        Err(_) => {
                            failed += 1;
                            break;
                        }
                    }
                    now = Instant::now();
                }
                (ops, failed, latency)
            })
        })
        .collect();
    let mut report = Report {
        name: format!("h3: {clients} HTTP/3 clients, one request each on its way, {load}"),
        ops: 0,
        failed: 0,
        refused: BTreeMap::new(),
        elapsed: Duration::ZERO,
        latency: Histogram::new(),
        at_most: Some(on_their_way_at_most(clients, 1)),
    };
    for worker in workers {
        let (ops, failed, latency) = worker.join().expect("a client thread panicked");
        report.ops += ops;
        report.failed += failed;
        report.latency.merge(&latency);
    }
    report.elapsed = started.elapsed();
    report
}

/// Command-line options of the form `--name value`.
pub struct Args {
    pairs: Vec<(String, String)>,
    /// Words that are not options, in order.
    pub words: Vec<String>,
}

impl Args {
    /// Reads the program's arguments.
    pub fn parse() -> Args {
        Args::from_words(std::env::args().skip(1))
    }

    /// Reads arguments given as words, as a shell splits them.
    pub fn from_words(args: impl IntoIterator<Item = String>) -> Args {
        let mut pairs = Vec::new();
        let mut words = Vec::new();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            if let Some(name) = arg.strip_prefix("--") {
                let value = args.next().unwrap_or_default();
                pairs.push((name.to_string(), value));
            } else {
                words.push(arg);
            }
        }
        Args { pairs, words }
    }

    /// The same arguments over those of a config file, whose text is
    /// `file`: an option the command line gives is taken from the command
    /// line, and any other from the file.
    ///
    /// The file has one option to a line, its name and then its value, as
    /// `partitions 4` or `--partitions 4`. An empty line and a line that
    /// starts with `#` say nothing.
    pub fn under(self, file: &str) -> Args {
        let mut pairs = Vec::new();
        for line in file.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (name, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            let name = name.strip_prefix("--").unwrap_or(name);
            pairs.push((name.to_string(), value.trim().to_string()));
        }
        // The last of an option's values is the one read.
        pairs.extend(self.pairs);
        Args {
            pairs,
            words: self.words,
        }
    }

    /// The value of `--name`, if given.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.pairs
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The value of `--name` parsed, or `default`.
    pub fn num<T: std::str::FromStr>(&self, name: &str, default: T) -> T {
        match self.get(name) {
            Some(text) => text
                .parse()
                .unwrap_or_else(|_| panic!("--{name} {text}: not a number")),
            None => default,
        }
    }

    /// Panics if an option was given that is not one of `known`, so that a
    /// mistyped option is not taken for one left out.
    pub fn only(&self, known: &[&str]) {
        for (name, _) in &self.pairs {
            assert!(
                known.contains(&name.as_str()),
                "--{name}: no such option; the options are --{}",
                known.join(", --")
            );
        }
    }

    /// Whether `--name` is `on`, or `default` when it is not given. Panics
    /// on any other value, so that a mistyped option does not run another
    /// benchmark than the one asked for.
    pub fn switch(&self, name: &str, default: bool) -> bool {
        match self.get(name) {
            None => default,
            Some("on") => true,
            Some("off") => false,
            Some(other) => panic!("--{name} {other}: on or off"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_runtime::Runtime;
    use zr_testkit::ledger::{Answer, Command, Query};

    #[test]
    fn a_key_is_k_and_its_number_below_the_count_of_keys() {
        for (i, keys) in [
            (0, 10_000),
            (9, 10_000),
            (12_345, 10_000),
            (10_000, 10_000),
            (7, 0),
            (u64::MAX, u64::MAX),
            (u64::MAX - 1, u64::MAX),
        ] {
            let key = KeyBuf::new(i, keys);
            assert_eq!(key.as_str(), format!("k{}", i % keys.max(1)));
            assert_eq!(key.as_bytes(), key.as_str().as_bytes());
        }
    }

    fn args(words: &[&str]) -> Args {
        Args::from_words(words.iter().map(|w| w.to_string()))
    }

    #[test]
    fn a_switch_is_on_or_off_as_given_and_its_default_when_not_given() {
        let args = args(&[
            "closed",
            "--direct-io",
            "on",
            "--bell",
            "off",
            "--depth",
            "8",
        ]);
        assert_eq!(args.words, ["closed"]);
        assert!(args.switch("direct-io", false));
        assert!(!args.switch("bell", true));
        assert!(args.switch("uring", true));
        assert!(!args.switch("shared-flush", false));
        assert_eq!(args.num("depth", 64), 8);
    }

    #[test]
    fn a_config_file_gives_the_options_that_the_command_line_leaves_out() {
        let file =
            "# the group\npeers a:1,b:1,c:1\n\n--partitions 2\n  dir  /var/lib/bench  \nid 0\n";
        let args = args(&["node", "--id", "2", "--sync", "os"]).under(file);
        assert_eq!(args.words, ["node"]);
        assert_eq!(args.get("peers"), Some("a:1,b:1,c:1"));
        assert_eq!(args.num("partitions", 4), 2);
        assert_eq!(args.get("dir"), Some("/var/lib/bench"));
        assert_eq!(args.get("sync"), Some("os"));
        // The command line's own comes first.
        assert_eq!(args.num("id", 9), 2);
        assert_eq!(args.get("listen"), None);
        // An option the file has is known or refused as any other.
        args.only(&["peers", "partitions", "dir", "id", "sync"]);
    }

    #[test]
    #[should_panic(expected = "--bell yes: on or off")]
    fn a_switch_that_is_neither_on_nor_off_is_refused() {
        args(&["--bell", "yes"]).switch("bell", true);
    }

    #[test]
    fn a_report_prints_the_mean_and_the_number_of_latencies_beside_the_percentiles_up_to_p9999() {
        // Each value is the largest of its bucket, so that every percentile
        // is exact.
        let mut latency = Histogram::new();
        for (count, nanos) in [
            (60_000, 1_023),
            (35_000, 2_047),
            (4_500, 4_095),
            (450, 8_191),
            (45, 16_383),
            (5, 32_767),
        ] {
            for _ in 0..count {
                latency.record(nanos);
            }
        }
        let mut report = Report {
            name: "a run".to_string(),
            ops: 100_000,
            failed: 0,
            refused: BTreeMap::new(),
            elapsed: Duration::from_secs(1),
            latency,
            at_most: Some(1),
        };
        assert_eq!(
            report.to_string(),
            "a run\n  100000 commands in 1.00 s: 100000/s, 0 failed\n  latency µs: min 1.0  p50 \
             1.0  p90 2.0  p99 4.1  p99.9 8.2  p99.99 16.4  max 32.8  mean 1.6  samples 100000\n  \
             mean latency x rate: 0.156 commands on their way at a time, of at most 1"
        );
        // 100,000 commands a second that took 1,560.3952 ns each.
        assert!((report.on_their_way() - 0.156_039_52).abs() < 1e-9);
        report.at_most = None;
        assert!(
            report
                .to_string()
                .ends_with("mean latency x rate: 0.156 commands on their way at a time")
        );
    }

    fn balance(handle: &Handle<Ledger>, key: &str) -> u64 {
        match handle.query(key, Query::Balance).wait() {
            Outcome::Answer {
                answer: Answer(n), ..
            } => n,
            other => panic!("expected an answer, got {other:?}"),
        }
    }

    #[test]
    fn a_command_is_timed_from_before_it_is_submitted() {
        // A submit that takes a while: whatever a caller does to hand a
        // command over is part of what the command took.
        const SUBMIT: Duration = Duration::from_millis(5);
        let runtime = Runtime::builder(Ledger)
            .partitions(1)
            .memory()
            .start()
            .expect("the runtime starts");
        let handle = runtime.handle();
        for depth in [1, 3] {
            let now = Instant::now();
            let (ops, failed, latency, refused) = keep_on_their_way_from(
                depth,
                now,
                now + Duration::from_millis(60),
                || {
                    std::thread::sleep(SUBMIT);
                    ((), handle.command("k", Command::Deposit(1)))
                },
                |(), _| {},
            );
            assert!(ops >= depth as u64, "depth {depth}: {ops} answered");
            assert_eq!(failed, 0, "depth {depth}: {refused:?}");
            assert_eq!(latency.count(), ops, "depth {depth}");
            assert!(
                latency.min() >= SUBMIT.as_nanos() as u64,
                "depth {depth}: a command was timed at {} ns, less than the {SUBMIT:?} its \
                 submit took",
                latency.min()
            );
        }
        drop(handle);
        runtime.shutdown();
    }

    #[test]
    fn a_caller_sends_to_every_key_before_it_sends_to_one_again() {
        let runtime = Runtime::builder(Ledger)
            .partitions(2)
            .memory()
            .start()
            .expect("the runtime starts");
        let handle = runtime.handle();
        let mut caller = Caller::new(&handle, 8, &Load::deposits(50));
        assert_eq!(caller.send(50, None), (50, 0));
        for k in 0..50 {
            assert_eq!(balance(&handle, &format!("k{k}")), 1, "k{k}");
        }
        assert_eq!(caller.send(20, None), (20, 0));
        assert_eq!(balance(&handle, "k20"), 2);
        assert_eq!(balance(&handle, "k21"), 1);
        let (answered, failed) = caller.run(Duration::from_millis(50));
        assert!(answered > 0);
        assert_eq!(failed, 0);
        assert!(caller.waiting.is_empty(), "a run waits for the last answer");
        drop(caller);
        drop(handle);
        runtime.shutdown();
    }
}
