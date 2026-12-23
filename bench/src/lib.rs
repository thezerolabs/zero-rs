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

pub mod archive_manifest;
pub mod blob;
pub mod blob_pins;
pub mod blob_sync;
mod cluster;
pub mod compare;
pub mod connections;
pub mod drive;
mod h3;
pub mod link;
mod load;
pub mod node;
mod options;
pub mod promotion;
pub mod rdma_pingpong;
pub mod scoped;
pub mod snapshot_memory;
pub mod state_restart;
pub mod store_write;
pub mod view;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use zr_base::Histogram;
use zr_client::rustls::{RootCertStore, pki_types::CertificateDer};
use zr_client::{
    AffineClient, AffinePipeline, Client, Message, Outbound, Pipeline, Reply, RequestId,
};
use zr_core::{IdemKey, RoutingSeed};
use zr_runtime::{Call, Handle, Outcome};
use zr_server::TlsSettings;
use zr_testkit::Ledger;

use load::IdemKeys;

pub use cluster::{ClusterStore, LocalGroup, REPLICAS, Wire, group_loop, group_open_loop};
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
    /// Commands accepted.
    pub ops: u64,
    /// Commands that were not accepted (refused, rejected, or unanswered).
    pub failed: u64,
    /// The commands that were not accepted, counted by the reason: the
    /// refusal code, `Rejected`, or `unanswered`. Empty where the reason is
    /// not known.
    pub refused: BTreeMap<String, u64>,
    /// How long the run took.
    pub elapsed: Duration,
    /// Latencies of accepted commands, in nanoseconds.
    pub latency: Histogram,
    /// Latencies of commands that were not accepted (refused, rejected, or
    /// failed), in nanoseconds.
    pub refused_latency: Histogram,
    /// The most commands the run has on their way at a time: its callers
    /// times what each keeps on its way. `None` for the open loop, which
    /// sends at its rate however many are on their way.
    pub at_most: Option<u64>,
}

impl Report {
    /// Commands accepted per second.
    pub fn rate(&self) -> f64 {
        self.ops as f64 / self.elapsed.as_secs_f64().max(1e-9)
    }

    /// Whether this run had zero failed (refused, rejected, or unanswered)
    /// commands, making its throughput and latency comparable.
    pub fn comparable(&self) -> bool {
        self.failed == 0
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
        if !self.comparable() {
            write!(f, " [not comparable]")?;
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

pub(crate) fn accepted(outcome: &Outcome<Ledger>) -> bool {
    matches!(outcome, Outcome::Accepted { .. })
}

/// Counts an outcome that was not an acceptance under its reason.
pub(crate) fn tally(outcome: &Outcome<Ledger>, refused: &mut BTreeMap<String, u64>) {
    let why = match outcome {
        Outcome::Refused(refusal) => format!("{:?}", refusal.code),
        Outcome::Rejected(_) => "Rejected".to_string(),
        _ => "Other".to_string(),
    };
    *refused.entry(why).or_default() += 1;
}

/// What one caller or client of a run measured: commands accepted, commands
/// that failed, accepted latencies, non-accepted latencies, and why commands
/// failed where that is known.
type ClientShare = (u64, u64, Histogram, Histogram, BTreeMap<String, u64>);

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
    let mut refused_latency = Histogram::new();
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
        let took = sent.elapsed().as_nanos() as u64;
        if accepted(&outcome) {
            latency.record(took);
            ops += 1;
        } else {
            refused_latency.record(took);
            failed += 1;
            tally(&outcome, &mut refused);
        }
        answered(about, &outcome);
        now = Instant::now();
    }
    (ops, failed, latency, refused_latency, refused)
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
        refused_latency: Histogram::new(),
        at_most: None,
    };
    for share in shares {
        report.ops += share.ops;
        report.failed += share.failed;
        for (why, n) in share.refused {
            *report.refused.entry(why).or_default() += n;
        }
        report.latency.merge(&share.latency);
        report.refused_latency.merge(&share.refused_latency);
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
    refused_latency: Histogram,
    done: Instant,
}

/// Sends one thread's share of the open loop and takes its answers.
fn send_share(handle: &Handle<Ledger>, plan: Plan) -> Share {
    let rate = plan.rate.max(1);
    let due_at =
        |n: u64| plan.started + Duration::from_nanos(n.saturating_mul(1_000_000_000) / rate);
    let mut latency = Histogram::new();
    let mut refused_latency = Histogram::new();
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
        let took = was_due.elapsed().as_nanos() as u64;
        if accepted(&outcome) {
            latency.record(took);
            ops += 1;
        } else {
            refused_latency.record(took);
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
        refused_latency,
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

/// Generates a self-signed TLS certificate for `localhost` together with a
/// client root store that trusts only that certificate, for in-process TLS
/// benchmark runs.
pub fn localhost_tls() -> io::Result<(TlsSettings, RootCertStore)> {
    let settings = TlsSettings::self_signed(&["localhost"])
        .map_err(|e| io::Error::other(format!("no self-signed certificate: {e}")))?;
    let cert = settings
        .cert_chain
        .first()
        .ok_or_else(|| io::Error::other("self-signed settings held no certificate"))?;
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(cert.as_ref().to_vec()))
        .map_err(|e| io::Error::other(format!("failed to trust self-signed certificate: {e}")))?;
    Ok((settings, roots))
}

/// Milliseconds per Linux `/proc/<pid>/task/<tid>/stat` clock tick (`USER_HZ = 100`).
const PROC_TICK_MS: u64 = 10;

/// Cumulative user and system processor time of the server's partition and edge
/// threads (`zr-part-*` and `zr-edge-*`), read per thread from
/// `/proc/self/task/*/stat` (and `schedstat` when active) on Linux so benchmark
/// client threads in the same process are excluded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServerThreadCpu {
    /// Number of `zr-part-*` threads observed.
    pub partition_threads: usize,
    /// Summed user-mode ticks (`10 ms` per tick) of `zr-part-*` threads.
    pub partition_user_ticks: u64,
    /// Summed kernel-mode ticks (`10 ms` per tick) of `zr-part-*` threads.
    pub partition_system_ticks: u64,
    /// Summed `schedstat` CPU execution nanoseconds of `zr-part-*` threads,
    /// when `/proc/self/task/*/schedstat` is readable and active.
    pub partition_exec_nanos: Option<u64>,
    /// Number of `zr-edge-*` threads observed.
    pub edge_threads: usize,
    /// Summed user-mode ticks (`10 ms` per tick) of `zr-edge-*` threads.
    pub edge_user_ticks: u64,
    /// Summed kernel-mode ticks (`10 ms` per tick) of `zr-edge-*` threads.
    pub edge_system_ticks: u64,
    /// Summed `schedstat` CPU execution nanoseconds of `zr-edge-*` threads,
    /// when `/proc/self/task/*/schedstat` is readable and active.
    pub edge_exec_nanos: Option<u64>,
}

impl ServerThreadCpu {
    /// Returns the processor time accumulated between `before` and `self`.
    pub fn delta(&self, before: &ServerThreadCpu) -> ServerThreadCpu {
        ServerThreadCpu {
            partition_threads: self.partition_threads.max(before.partition_threads),
            partition_user_ticks: self
                .partition_user_ticks
                .saturating_sub(before.partition_user_ticks),
            partition_system_ticks: self
                .partition_system_ticks
                .saturating_sub(before.partition_system_ticks),
            partition_exec_nanos: self
                .partition_exec_nanos
                .zip(before.partition_exec_nanos)
                .map(|(after, start)| after.saturating_sub(start)),
            edge_threads: self.edge_threads.max(before.edge_threads),
            edge_user_ticks: self.edge_user_ticks.saturating_sub(before.edge_user_ticks),
            edge_system_ticks: self
                .edge_system_ticks
                .saturating_sub(before.edge_system_ticks),
            edge_exec_nanos: self
                .edge_exec_nanos
                .zip(before.edge_exec_nanos)
                .map(|(after, start)| after.saturating_sub(start)),
        }
    }

    /// Whether both partition and edge totals carry nanosecond `schedstat`
    /// measurements instead of 10 ms `stat` ticks.
    pub fn uses_schedstat(&self) -> bool {
        self.partition_exec_nanos.is_some() && self.edge_exec_nanos.is_some()
    }

    /// Partition user-mode processor time in milliseconds from `stat` ticks.
    pub fn partition_user_ms(&self) -> u64 {
        self.partition_user_ticks * PROC_TICK_MS
    }

    /// Partition kernel-mode processor time in milliseconds from `stat` ticks.
    pub fn partition_system_ms(&self) -> u64 {
        self.partition_system_ticks * PROC_TICK_MS
    }

    /// Edge user-mode processor time in milliseconds from `stat` ticks.
    pub fn edge_user_ms(&self) -> u64 {
        self.edge_user_ticks * PROC_TICK_MS
    }

    /// Edge kernel-mode processor time in milliseconds from `stat` ticks.
    pub fn edge_system_ms(&self) -> u64 {
        self.edge_system_ticks * PROC_TICK_MS
    }

    /// Total partition-thread processor time in milliseconds (nanosecond
    /// `schedstat` when available, otherwise `stat` ticks).
    pub fn partition_ms(&self) -> f64 {
        if self.uses_schedstat() {
            self.partition_exec_nanos.unwrap_or(0) as f64 / 1_000_000.0
        } else {
            (self.partition_user_ticks + self.partition_system_ticks) as f64 * PROC_TICK_MS as f64
        }
    }

    /// Total edge-thread processor time in milliseconds (nanosecond
    /// `schedstat` when available, otherwise `stat` ticks).
    pub fn edge_ms(&self) -> f64 {
        if self.uses_schedstat() {
            self.edge_exec_nanos.unwrap_or(0) as f64 / 1_000_000.0
        } else {
            (self.edge_user_ticks + self.edge_system_ticks) as f64 * PROC_TICK_MS as f64
        }
    }

    /// Combined partition and edge thread processor time in milliseconds.
    pub fn total_ms(&self) -> f64 {
        self.partition_ms() + self.edge_ms()
    }
}

/// Parses `(comm, utime_ticks, stime_ticks)` from one line of Linux
/// `/proc/<pid>/task/<tid>/stat`.
#[cfg(any(target_os = "linux", test))]
fn parse_task_stat(stat: &str) -> Option<(&str, u64, u64)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close < open + 1 {
        return None;
    }
    let comm = &stat[open + 1..close];
    let after = stat.get(close + 1..)?;
    let mut fields = after.split_whitespace();
    let user = fields.nth(11)?.parse().ok()?;
    let system = fields.next()?.parse().ok()?;
    Some((comm, user, system))
}

/// Parses CPU execution time in nanoseconds (field 0) from Linux
/// `/proc/<pid>/task/<tid>/schedstat`.
#[cfg(any(target_os = "linux", test))]
fn parse_schedstat_nanos(text: &str) -> Option<u64> {
    text.split_whitespace().next()?.parse().ok()
}

/// Reads cumulative processor time of this process's `zr-part-*` and
/// `zr-edge-*` threads on Linux, excluding benchmark client threads. Returns
/// `None` on non-Linux platforms or if `/proc/self/task` cannot be read.
pub fn read_server_thread_cpu() -> Option<ServerThreadCpu> {
    #[cfg(target_os = "linux")]
    {
        let entries = std::fs::read_dir("/proc/self/task").ok()?;
        let mut cpu = ServerThreadCpu::default();
        let mut part_ns = 0u64;
        let mut edge_ns = 0u64;
        let mut schedstat_ok = true;
        let mut any_schedstat_nonzero = false;

        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(stat) = std::fs::read_to_string(path.join("stat")) else {
                continue;
            };
            let Some((comm, user, system)) = parse_task_stat(&stat) else {
                continue;
            };
            let is_part = comm.starts_with("zr-part-");
            let is_edge = !is_part && comm.starts_with("zr-edge-");
            if !is_part && !is_edge {
                continue;
            }
            if is_part {
                cpu.partition_threads += 1;
                cpu.partition_user_ticks += user;
                cpu.partition_system_ticks += system;
            } else {
                cpu.edge_threads += 1;
                cpu.edge_user_ticks += user;
                cpu.edge_system_ticks += system;
            }
            if schedstat_ok {
                match std::fs::read_to_string(path.join("schedstat"))
                    .ok()
                    .and_then(|s| parse_schedstat_nanos(&s))
                {
                    Some(ns) => {
                        if ns > 0 {
                            any_schedstat_nonzero = true;
                        }
                        if is_part {
                            part_ns = part_ns.saturating_add(ns);
                        } else {
                            edge_ns = edge_ns.saturating_add(ns);
                        }
                    }
                    None => schedstat_ok = false,
                }
            }
        }
        if schedstat_ok && any_schedstat_nonzero {
            cpu.partition_exec_nanos = Some(part_ns);
            cpu.edge_exec_nanos = Some(edge_ns);
        }
        Some(cpu)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Process-wide and replica-thread processor time snapshot on Linux, read from
/// `/proc/self/stat` and `/proc/self/task/*/schedstat` without `unsafe`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessCpu {
    /// Process-wide user-mode ticks (`10 ms` per tick).
    pub user_ticks: u64,
    /// Process-wide kernel-mode ticks (`10 ms` per tick).
    pub system_ticks: u64,
    /// Summed `schedstat` CPU execution nanoseconds across all threads in the process.
    pub process_exec_nanos: Option<u64>,
    /// Summed `schedstat` CPU execution nanoseconds across replica threads
    /// (`zr-part-*`, `zr-disk-*`, `zr-link-*`), excluding benchmark caller threads.
    pub replica_exec_nanos: Option<u64>,
    /// Summed user + kernel ticks across replica threads.
    pub replica_ticks: u64,
}

impl ProcessCpu {
    /// Returns the processor time accumulated between `before` and `self`.
    pub fn delta(&self, before: &ProcessCpu) -> ProcessCpu {
        ProcessCpu {
            user_ticks: self.user_ticks.saturating_sub(before.user_ticks),
            system_ticks: self.system_ticks.saturating_sub(before.system_ticks),
            process_exec_nanos: self
                .process_exec_nanos
                .zip(before.process_exec_nanos)
                .map(|(a, b)| a.saturating_sub(b)),
            replica_exec_nanos: self
                .replica_exec_nanos
                .zip(before.replica_exec_nanos)
                .map(|(a, b)| a.saturating_sub(b)),
            replica_ticks: self.replica_ticks.saturating_sub(before.replica_ticks),
        }
    }

    /// Whether nanosecond `schedstat` execution counters are populated.
    pub fn uses_schedstat(&self) -> bool {
        self.process_exec_nanos.is_some() && self.replica_exec_nanos.is_some()
    }

    /// Process-wide user CPU time in milliseconds from `stat` ticks.
    pub fn user_ms(&self) -> u64 {
        self.user_ticks * PROC_TICK_MS
    }

    /// Process-wide system CPU time in milliseconds from `stat` ticks.
    pub fn system_ms(&self) -> u64 {
        self.system_ticks * PROC_TICK_MS
    }

    /// Total process-wide CPU time in milliseconds (`schedstat` when available).
    pub fn process_ms(&self) -> f64 {
        if let Some(ns) = self.process_exec_nanos {
            ns as f64 / 1_000_000.0
        } else {
            (self.user_ticks + self.system_ticks) as f64 * PROC_TICK_MS as f64
        }
    }

    /// Total replica-thread CPU time in milliseconds (`schedstat` when available).
    pub fn replica_ms(&self) -> f64 {
        if let Some(ns) = self.replica_exec_nanos {
            ns as f64 / 1_000_000.0
        } else {
            self.replica_ticks as f64 * PROC_TICK_MS as f64
        }
    }
}

/// Reads cumulative process-wide and replica-thread processor time on Linux.
/// Returns `None` on non-Linux platforms or when `/proc/self` is unreadable.
pub fn read_process_cpu() -> Option<ProcessCpu> {
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
        let (_, user_ticks, system_ticks) = parse_task_stat(&stat)?;
        let mut cpu = ProcessCpu {
            user_ticks,
            system_ticks,
            ..ProcessCpu::default()
        };
        let mut proc_ns = 0u64;
        let mut rep_ns = 0u64;
        let mut schedstat_ok = true;
        let mut any_nonzero = false;
        if let Ok(entries) = std::fs::read_dir("/proc/self/task") {
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(tstat) = std::fs::read_to_string(path.join("stat")) else {
                    continue;
                };
                let Some((comm, u, s)) = parse_task_stat(&tstat) else {
                    continue;
                };
                let is_replica = comm.starts_with("zr-part-")
                    || comm.starts_with("zr-disk-")
                    || comm.starts_with("zr-link-");
                if is_replica {
                    cpu.replica_ticks = cpu.replica_ticks.saturating_add(u.saturating_add(s));
                }
                if schedstat_ok {
                    match std::fs::read_to_string(path.join("schedstat"))
                        .ok()
                        .and_then(|t| parse_schedstat_nanos(&t))
                    {
                        Some(ns) => {
                            if ns > 0 {
                                any_nonzero = true;
                            }
                            proc_ns = proc_ns.saturating_add(ns);
                            if is_replica {
                                rep_ns = rep_ns.saturating_add(ns);
                            }
                        }
                        None => schedstat_ok = false,
                    }
                }
            }
        }
        if schedstat_ok && any_nonzero {
            cpu.process_exec_nanos = Some(proc_ns);
            cpu.replica_exec_nanos = Some(rep_ns);
        }
        Some(cpu)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Maximum time open-loop benchmark drivers wait past `deadline` for in-flight
/// requests to finish before counting them as `"unanswered"`.
pub(crate) const OPEN_LOOP_GRACE: Duration = Duration::from_secs(30);

/// Maximum queued replies configured on non-blocking open-loop native clients.
pub(crate) const OPEN_LOOP_MAX_QUEUED: usize = 65_536;

/// Short write timeout configured on non-blocking open-loop native clients so
/// socket backpressure returns promptly and lets the loop drain replies.
pub(crate) const OPEN_LOOP_WRITE_TIMEOUT: Duration = Duration::from_millis(1);

/// Overflow-safe offset from `started` for scheduled command `n` (0-indexed)
/// at `rate` commands per second.
pub(crate) fn due_after(n: u64, rate: u64) -> Duration {
    let rate = u128::from(rate.max(1));
    let nanos = u128::from(n) * 1_000_000_000u128 / rate;
    let secs = u64::try_from(nanos / 1_000_000_000u128).unwrap_or(u64::MAX);
    let subsec = (nanos % 1_000_000_000u128) as u32;
    Duration::new(secs, subsec)
}

/// Exact number of commands scheduled in `[0, duration)` at `rate` commands per
/// second, matching `due_after(n, rate) < duration`.
pub(crate) fn scheduled_count(duration: Duration, rate: u64) -> u64 {
    let rate = u128::from(rate.max(1));
    let total = duration
        .as_nanos()
        .saturating_mul(rate)
        .div_ceil(1_000_000_000u128);
    u64::try_from(total).unwrap_or(u64::MAX)
}

pub(crate) fn is_would_block_or_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Parameters for a native-protocol network benchmark phase.
#[derive(Clone, Copy, Debug)]
pub struct NetworkRun<'a> {
    /// Number of concurrent client connections (clamped to at least 1).
    pub clients: usize,
    /// Command load specification.
    pub load: &'a Load,
    /// Duration each client sends commands.
    pub duration: Duration,
    /// Maximum commands in flight per client (clamped to at least 1).
    pub depth: usize,
    /// Commands per batch frame, or `0` for one command per frame.
    pub batch: usize,
    /// When `Some(rate)`, run open-loop at `rate` commands/s total across
    /// `clients` instead of closed-loop.
    pub rate: Option<u64>,
}

/// How benchmark clients connect to a server in [`network_measured`] and
/// [`hold_idle_network`].
#[derive(Clone)]
pub enum NetworkTarget {
    /// Ordinary native TCP connection (`Client::connect`).
    Tcp(SocketAddr),
    /// Local Unix-socket shared-memory ring pair (`Client::connect_shm`).
    Shm(PathBuf),
    /// Ordinary native TLS (`ALPN zr1`) connection (`Client::connect_tls`).
    TcpTls(SocketAddr, Arc<RootCertStore>),
    /// Partition-affine native TCP client (`AffineClient::connect` + `warm`).
    Affine(SocketAddr),
    /// Partition-affine native TLS (`ALPN zr1`) client
    /// (`AffineClient::connect_tls` + `warm`).
    AffineTls(SocketAddr, Arc<RootCertStore>),
}

impl NetworkTarget {
    fn label(&self) -> &'static str {
        match self {
            NetworkTarget::Tcp(_) => "network",
            NetworkTarget::Shm(_) => "network (shm)",
            NetworkTarget::TcpTls(_, _) => "network (tls)",
            NetworkTarget::Affine(_) => "network (affine)",
            NetworkTarget::AffineTls(_, _) => "network (affine, tls)",
        }
    }

    fn connect(&self) -> BenchClient {
        match self {
            NetworkTarget::Tcp(addr) => {
                BenchClient::Ordinary(Box::new(Client::connect(addr).expect("could not connect")))
            }
            NetworkTarget::Shm(path) => BenchClient::Ordinary(Box::new(
                Client::connect_shm(path).expect("could not connect over shared memory"),
            )),
            NetworkTarget::TcpTls(addr, roots) => BenchClient::Ordinary(Box::new(
                Client::connect_tls(addr, "localhost", roots.as_ref().clone())
                    .expect("could not connect over TLS"),
            )),
            NetworkTarget::Affine(addr) => {
                let mut client = AffineClient::connect(addr).expect("could not connect");
                client
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .expect("timeout");
                assert!(
                    client.is_affine(),
                    "server did not advertise partition attachment and routing; enable \
                     attach_to_partitions and tell_routing"
                );
                let _ = client.warm().expect("could not warm affine client");
                BenchClient::Affine(Box::new(client))
            }
            NetworkTarget::AffineTls(addr, roots) => {
                let mut client =
                    AffineClient::connect_tls(addr, "localhost", roots.as_ref().clone())
                        .expect("could not connect over TLS");
                client
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .expect("timeout");
                assert!(
                    client.is_affine(),
                    "server did not advertise partition attachment and routing; enable \
                     attach_to_partitions and tell_routing"
                );
                let _ = client.warm().expect("could not warm affine client");
                BenchClient::Affine(Box::new(client))
            }
        }
    }
}

enum BenchClient {
    Ordinary(Box<Client>),
    Affine(Box<AffineClient>),
}

impl BenchClient {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            BenchClient::Ordinary(client) => client.set_read_timeout(timeout),
            BenchClient::Affine(client) => client.set_read_timeout(timeout),
        }
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            BenchClient::Ordinary(client) => client.set_write_timeout(timeout),
            BenchClient::Affine(client) => client.set_write_timeout(timeout),
        }
    }

    fn set_max_queued(&mut self, max: usize) {
        match self {
            BenchClient::Ordinary(client) => client.set_max_queued(max),
            BenchClient::Affine(client) => client.set_max_queued(max),
        }
    }

    fn set_autoflush(&mut self, on: bool) {
        match self {
            BenchClient::Ordinary(client) => client.set_autoflush(on),
            BenchClient::Affine(client) => client.set_autoflush(on),
        }
    }

    fn unsent(&self) -> usize {
        match self {
            BenchClient::Ordinary(client) => client.unsent(),
            BenchClient::Affine(client) => client.unsent(),
        }
    }

    fn send(&mut self, message: Message) -> io::Result<RequestId> {
        match self {
            BenchClient::Ordinary(client) => client.send(message),
            BenchClient::Affine(client) => client.send(message),
        }
    }

    fn send_batch(&mut self, messages: &mut [Message]) -> io::Result<()> {
        match self {
            BenchClient::Ordinary(client) => client.send_batch(messages),
            BenchClient::Affine(client) => client.send_batch(messages),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            BenchClient::Ordinary(client) => client.flush(),
            BenchClient::Affine(client) => client.flush(),
        }
    }

    fn try_recv(&mut self) -> io::Result<Option<Outbound>> {
        match self {
            BenchClient::Ordinary(client) => client.try_recv(),
            BenchClient::Affine(client) => client.try_recv(),
        }
    }

    fn call(&mut self, message: Message) -> io::Result<Reply> {
        match self {
            BenchClient::Ordinary(client) => client.call(message),
            BenchClient::Affine(client) => client.call(message),
        }
    }

    fn pipeline(&mut self, depth: usize) -> BenchPipeline<'_> {
        match self {
            BenchClient::Ordinary(client) => BenchPipeline::Ordinary(client.pipeline(depth)),
            BenchClient::Affine(client) => BenchPipeline::Affine(client.pipeline(depth)),
        }
    }
}

enum BenchPipeline<'a> {
    Ordinary(Pipeline<'a>),
    Affine(AffinePipeline<'a>),
}

impl BenchPipeline<'_> {
    fn in_flight(&self) -> usize {
        match self {
            BenchPipeline::Ordinary(p) => p.in_flight(),
            BenchPipeline::Affine(p) => p.in_flight(),
        }
    }

    fn send(&mut self, message: Message) -> io::Result<RequestId> {
        match self {
            BenchPipeline::Ordinary(p) => p.send(message),
            BenchPipeline::Affine(p) => p.send(message),
        }
    }

    fn send_batch(&mut self, messages: &mut [Message]) -> io::Result<()> {
        match self {
            BenchPipeline::Ordinary(p) => p.send_batch(messages),
            BenchPipeline::Affine(p) => p.send_batch(messages),
        }
    }

    fn recv(&mut self) -> io::Result<Outbound> {
        match self {
            BenchPipeline::Ordinary(p) => p.recv(),
            BenchPipeline::Affine(p) => p.recv(),
        }
    }
}

#[derive(Default)]
struct GateState {
    ready: usize,
    started: Option<Instant>,
    done: usize,
    finished: bool,
    aborted: bool,
}

/// Panic-safe two-phase rendezvous between the main benchmark thread and client
/// worker threads so snapshots bracket pure command traffic (excluding connect,
/// TLS handshake, `warm()`, and socket teardown) and all workers share the
/// exact post-handshake `started` instant.
pub(crate) struct PhaseGate {
    total: usize,
    state: Mutex<GateState>,
    changed: Condvar,
}

impl PhaseGate {
    pub(crate) fn new(total: usize) -> Arc<PhaseGate> {
        Arc::new(PhaseGate {
            total,
            state: Mutex::new(GateState::default()),
            changed: Condvar::new(),
        })
    }

    pub(crate) fn abort(&self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.aborted = true;
        self.changed.notify_all();
    }

    pub(crate) fn worker_ready(&self) -> Option<Instant> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.ready += 1;
        self.changed.notify_all();
        while s.started.is_none() && !s.aborted {
            s = self.changed.wait(s).unwrap_or_else(|e| e.into_inner());
        }
        if s.aborted { None } else { s.started }
    }

    pub(crate) fn worker_done(&self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.done += 1;
        self.changed.notify_all();
        while !s.finished && !s.aborted {
            s = self.changed.wait(s).unwrap_or_else(|e| e.into_inner());
        }
    }

    pub(crate) fn wait_all_ready(&self) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while s.ready < self.total && !s.aborted {
            s = self.changed.wait(s).unwrap_or_else(|e| e.into_inner());
        }
        !s.aborted
    }

    pub(crate) fn release_start(&self) -> Instant {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        s.started = Some(now);
        self.changed.notify_all();
        now
    }

    pub(crate) fn wait_all_done(&self) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while s.done < self.total && !s.aborted {
            s = self.changed.wait(s).unwrap_or_else(|e| e.into_inner());
        }
        !s.aborted
    }

    pub(crate) fn release_finish(&self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.finished = true;
        self.changed.notify_all();
    }
}

pub(crate) struct GateGuard {
    gate: Arc<PhaseGate>,
    active: bool,
}

impl GateGuard {
    pub(crate) fn new(gate: &Arc<PhaseGate>) -> GateGuard {
        GateGuard {
            gate: Arc::clone(gate),
            active: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for GateGuard {
    fn drop(&mut self) {
        if self.active {
            self.gate.abort();
        }
    }
}

#[derive(Clone, Copy)]
struct ClientWork {
    first: u64,
    load: Load,
    duration: Duration,
    depth: usize,
    batch: usize,
}

fn network_report_name(
    label: &str,
    clients: usize,
    depth: usize,
    batch: usize,
    load: &Load,
) -> String {
    if depth == 1 && batch == 0 {
        format!("{label}: {clients} native clients, one command each on its way, {load}")
    } else if batch == 0 {
        format!("{label}: {clients} native clients, {depth} commands each on their way, {load}")
    } else {
        format!(
            "{label}: {clients} native clients, {depth} commands each on their way \
             in batches of {batch}, {load}"
        )
    }
}

fn network_open_loop_report_name(
    label: &str,
    clients: usize,
    rate: u64,
    batch: usize,
    load: &Load,
) -> String {
    if batch <= 1 {
        format!("{label} open loop: {rate}/s across {clients} native clients, {load}")
    } else {
        format!(
            "{label} open loop: {rate}/s across {clients} native clients, batches up to {batch}, \
             {load}"
        )
    }
}

/// Runs `clients` native-protocol TCP connections in open-loop mode at `rate`
/// commands/s total for `duration`, timing every reply from its scheduled due
/// instant.
pub fn network_open_loop(
    addr: SocketAddr,
    clients: usize,
    rate: u64,
    load: &Load,
    duration: Duration,
    depth: usize,
    batch: usize,
) -> Report {
    network_measured(
        NetworkTarget::Tcp(addr),
        NetworkRun {
            clients,
            load,
            duration,
            depth,
            batch,
            rate: Some(rate.max(1)),
        },
        || {},
        |_| {},
    )
    .0
}

/// Runs `clients` warmed partition-affine native TCP clients against `addr`,
/// matching [`network`] in load shape and reporting.
pub fn network_affine(
    addr: SocketAddr,
    clients: usize,
    load: &Load,
    duration: Duration,
    depth: usize,
    batch: usize,
) -> Report {
    network_measured(
        NetworkTarget::Affine(addr),
        NetworkRun {
            clients,
            load,
            duration,
            depth,
            batch,
            rate: None,
        },
        || {},
        |_| {},
    )
    .0
}

/// Runs `clients` ordinary native TLS (`ALPN zr1`) clients against `addr`,
/// verifying the server against `roots` for `localhost`.
pub fn network_tls(
    addr: SocketAddr,
    roots: RootCertStore,
    clients: usize,
    load: &Load,
    duration: Duration,
    depth: usize,
    batch: usize,
) -> Report {
    network_measured(
        NetworkTarget::TcpTls(addr, Arc::new(roots)),
        NetworkRun {
            clients,
            load,
            duration,
            depth,
            batch,
            rate: None,
        },
        || {},
        |_| {},
    )
    .0
}

/// Runs `clients` warmed partition-affine native TLS (`ALPN zr1`) clients
/// against `addr`, verifying the server against `roots` for `localhost`.
pub fn network_affine_tls(
    addr: SocketAddr,
    roots: RootCertStore,
    clients: usize,
    load: &Load,
    duration: Duration,
    depth: usize,
    batch: usize,
) -> Report {
    network_measured(
        NetworkTarget::AffineTls(addr, Arc::new(roots)),
        NetworkRun {
            clients,
            load,
            duration,
            depth,
            batch,
            rate: None,
        },
        || {},
        |_| {},
    )
    .0
}

/// Runs a native-protocol network phase with synchronized `on_ready` and
/// `on_done` callbacks.
///
/// Every client thread connects (and calls [`AffineClient::warm`] for affine
/// targets) before `on_ready` runs, and holds its connections open until
/// `on_done` returns, so counter and CPU snapshots cover pure steady-state
/// command traffic without connect, TLS handshake, attach, or close noise.
pub fn network_measured<B, A>(
    target: NetworkTarget,
    run: NetworkRun<'_>,
    on_ready: impl FnOnce() -> B,
    on_done: impl FnOnce(&B) -> A,
) -> (Report, B, A) {
    let label = target.label();
    let load = *run.load;
    let depth = run.depth.max(1);
    let batch = run.batch.min(depth);
    let count = run.clients.max(1);
    let open_rate = run.rate.map(|r| r.max(1));
    let gate = PhaseGate::new(count);
    let mut main_guard = GateGuard::new(&gate);
    let stop = Arc::new(AtomicBool::new(false));
    let workers: Vec<_> = (0..count)
        .map(|c| {
            let stop = stop.clone();
            let target = target.clone();
            let gate = Arc::clone(&gate);
            let work = ClientWork {
                first: c as u64 * 1_000_003,
                load,
                duration: run.duration,
                depth,
                batch: if open_rate.is_some() {
                    run.batch
                } else {
                    batch
                },
            };
            std::thread::spawn(move || {
                let mut guard = GateGuard::new(&gate);
                let share = if let Some(rate) = open_rate {
                    network_open_loop_worker(
                        &target,
                        work,
                        c as u64,
                        count as u64,
                        rate,
                        &stop,
                        &gate,
                    )
                } else if work.depth == 1 && work.batch == 0 {
                    one_at_a_time(&target, work, &stop, Some(&gate))
                } else {
                    pipelined(&target, work, &stop, Some(&gate))
                };
                guard.disarm();
                share
            })
        })
        .collect();

    if !gate.wait_all_ready() {
        main_guard.disarm();
        for worker in workers {
            let _ = worker.join().expect("a client thread panicked");
        }
        panic!("a client thread exited before becoming ready");
    }
    let before = on_ready();
    let started = gate.release_start();

    if !gate.wait_all_done() {
        stop.store(true, Ordering::Relaxed);
        main_guard.disarm();
        for worker in workers {
            let _ = worker.join().expect("a client thread panicked");
        }
        panic!("a client thread exited before completing the run");
    }
    let elapsed = started.elapsed();
    let after = on_done(&before);
    gate.release_finish();
    main_guard.disarm();

    let (name, at_most) = match open_rate {
        Some(rate) => (
            network_open_loop_report_name(label, count, rate, run.batch, &load),
            None,
        ),
        None => (
            network_report_name(label, run.clients, depth, batch, &load),
            Some(on_their_way_at_most(run.clients, depth)),
        ),
    };
    let mut report = Report {
        name,
        ops: 0,
        failed: 0,
        refused: BTreeMap::new(),
        elapsed,
        latency: Histogram::new(),
        refused_latency: Histogram::new(),
        at_most,
    };
    for worker in workers {
        let (ops, failed, latency, refused_latency, refused) =
            worker.join().expect("a client thread panicked");
        report.ops += ops;
        report.failed += failed;
        report.latency.merge(&latency);
        report.refused_latency.merge(&refused_latency);
        for (why, n) in refused {
            *report.refused.entry(why).or_default() += n;
        }
    }
    stop.store(true, Ordering::Relaxed);
    (report, before, after)
}

/// Opens `clients` (at least 1) silent connections against `target`, waits
/// briefly for the server to settle into its idle state, calls `on_ready`,
/// holds every connection open without sending for `duration`, calls `on_done`,
/// and then closes the connections.
pub fn hold_idle_network<B, A>(
    target: NetworkTarget,
    clients: usize,
    duration: Duration,
    on_ready: impl FnOnce() -> B,
    on_done: impl FnOnce(&B) -> A,
) -> (B, A) {
    let count = clients.max(1);
    let mut held = Vec::with_capacity(count);
    for _ in 0..count {
        let mut client = target.connect();
        client
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("timeout");
        held.push(client);
    }
    let settle = duration.min(Duration::from_millis(50));
    if !settle.is_zero() {
        std::thread::sleep(settle);
    }
    let before = on_ready();
    if !duration.is_zero() {
        std::thread::sleep(duration);
    }
    let after = on_done(&before);
    drop(held);
    (before, after)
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
            let work = ClientWork {
                first: c as u64 * 1_000_003,
                load,
                duration,
                depth,
                batch,
            };
            std::thread::spawn(move || {
                if work.depth == 1 && work.batch == 0 {
                    one_at_a_time(&target, work, &stop, None)
                } else {
                    pipelined(&target, work, &stop, None)
                }
            })
        })
        .collect();
    let mut report = Report {
        name: network_report_name(label, clients, depth, batch, &load),
        ops: 0,
        failed: 0,
        refused: BTreeMap::new(),
        elapsed: Duration::ZERO,
        latency: Histogram::new(),
        refused_latency: Histogram::new(),
        at_most: Some(on_their_way_at_most(clients, depth)),
    };
    for worker in workers {
        let (ops, failed, latency, refused_latency, refused) =
            worker.join().expect("a client thread panicked");
        report.ops += ops;
        report.failed += failed;
        report.latency.merge(&latency);
        report.refused_latency.merge(&refused_latency);
        for (why, n) in refused {
            *report.refused.entry(why).or_default() += n;
        }
    }
    stop.store(true, Ordering::Relaxed);
    report.elapsed = started.elapsed();
    report
}

/// One client of [`network`], [`network_shm`], or [`network_measured`] with one
/// command at a time on its way.
fn one_at_a_time(
    target: &NetworkTarget,
    work: ClientWork,
    stop: &AtomicBool,
    gate: Option<&PhaseGate>,
) -> ClientShare {
    let mut next = work.first;
    let mut latency = Histogram::new();
    let mut refused_latency = Histogram::new();
    let (mut ops, mut failed) = (0u64, 0u64);
    let mut refused = BTreeMap::new();
    let mut idem = work.load.idem_keys();
    let (mut now, deadline, mut client) = match gate {
        Some(gate) => {
            let mut client = target.connect();
            client
                .set_read_timeout(Some(Duration::from_secs(30)))
                .expect("timeout");
            let Some(now) = gate.worker_ready() else {
                return (0, 0, latency, refused_latency, refused);
            };
            (now, now + work.duration, client)
        }
        None => {
            // The first look at the clock is this one, so that the first
            // command goes out however late the thread runs or the connection
            // is made.
            let now = Instant::now();
            let mut client = target.connect();
            client
                .set_read_timeout(Some(Duration::from_secs(30)))
                .expect("timeout");
            (now, now + work.duration, client)
        }
    };
    while now < deadline && !stop.load(Ordering::Relaxed) {
        next += 1;
        let sent = Instant::now();
        let message = work
            .load
            .message(&KeyBuf::new(next, work.load.keys), &mut idem);
        let reply = client.call(message);
        let took = sent.elapsed().as_nanos() as u64;
        match reply {
            Ok(Reply::Accepted { .. }) => {
                latency.record(took);
                ops += 1;
            }
            Ok(other) => {
                refused_latency.record(took);
                failed += 1;
                let why = match other {
                    Reply::Rejected { .. } => "Rejected".to_string(),
                    Reply::Refused(refusal) => format!("{:?}", refusal.code),
                    _ => "Other".to_string(),
                };
                *refused.entry(why).or_default() += 1;
            }
            Err(_) => {
                refused_latency.record(took);
                failed += 1;
                *refused.entry("unanswered".to_string()).or_default() += 1;
                break;
            }
        }
        now = Instant::now();
    }
    if let Some(gate) = gate {
        gate.worker_done();
    }
    (ops, failed, latency, refused_latency, refused)
}

/// One client of [`network`], [`network_shm`], or [`network_measured`] that
/// keeps `depth` commands on their way, in batches of `batch` unless that is 0.
fn pipelined(
    target: &NetworkTarget,
    work: ClientWork,
    stop: &AtomicBool,
    gate: Option<&PhaseGate>,
) -> ClientShare {
    let mut next = work.first;
    let mut latency = Histogram::new();
    let mut refused_latency = Histogram::new();
    let (mut ops, mut failed) = (0u64, 0u64);
    let mut refused = BTreeMap::new();
    let (began, deadline, mut client) = match gate {
        Some(gate) => {
            let mut client = target.connect();
            client
                .set_read_timeout(Some(Duration::from_secs(30)))
                .expect("timeout");
            let Some(began) = gate.worker_ready() else {
                return (0, 0, latency, refused_latency, refused);
            };
            (began, began + work.duration, client)
        }
        None => {
            // The first look at the clock is this one, so that the first
            // commands go out however late the thread runs or the connection is
            // made.
            let began = Instant::now();
            let mut client = target.connect();
            client
                .set_read_timeout(Some(Duration::from_secs(30)))
                .expect("timeout");
            (began, began + work.duration, client)
        }
    };
    let mut first = Some(began);
    // What is queued goes out in one write when the client next waits for
    // a reply.
    client.set_autoflush(false);
    {
        let mut pipeline = client.pipeline(work.depth);
        let mut idem = work.load.idem_keys();
        let mut command = |n: u64| {
            work.load
                .message(&KeyBuf::new(n, work.load.keys), &mut idem)
        };
        // When each command on its way was handed to the client.
        let mut sent: HashMap<RequestId, Instant> = HashMap::with_capacity(work.depth);
        let mut messages = Vec::with_capacity(work.batch);
        let mut sending = true;
        'run: loop {
            sending = sending
                && first.take().unwrap_or_else(Instant::now) < deadline
                && !stop.load(Ordering::Relaxed);
            if sending && work.batch == 0 {
                while pipeline.in_flight() < work.depth {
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
                while pipeline.in_flight() + work.batch <= work.depth {
                    messages.clear();
                    for _ in 0..work.batch {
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
            let took = at.elapsed().as_nanos() as u64;
            let why = match outbound.reply {
                Reply::Accepted { .. } => {
                    latency.record(took);
                    ops += 1;
                    continue;
                }
                Reply::Rejected { .. } => "Rejected".to_string(),
                Reply::Refused(refusal) => format!("{:?}", refusal.code),
                _ => "Other".to_string(),
            };
            refused_latency.record(took);
            failed += 1;
            *refused.entry(why).or_default() += 1;
        }
        if !sent.is_empty() {
            failed += sent.len() as u64;
            *refused.entry("unanswered".to_string()).or_default() += sent.len() as u64;
        }
    }
    if let Some(gate) = gate {
        gate.worker_done();
    }
    (ops, failed, latency, refused_latency, refused)
}

fn network_open_loop_worker(
    target: &NetworkTarget,
    work: ClientWork,
    first: u64,
    step: u64,
    rate: u64,
    stop: &AtomicBool,
    gate: &PhaseGate,
) -> ClientShare {
    let mut latency = Histogram::new();
    let mut refused_latency = Histogram::new();
    let (mut ops, mut failed) = (0u64, 0u64);
    let mut refused = BTreeMap::new();
    let mut client = target.connect();
    client
        .set_read_timeout(Some(OPEN_LOOP_GRACE))
        .expect("read timeout");
    client
        .set_write_timeout(Some(OPEN_LOOP_WRITE_TIMEOUT))
        .expect("write timeout");
    client.set_max_queued(OPEN_LOOP_MAX_QUEUED);
    client.set_autoflush(false);

    let Some(started) = gate.worker_ready() else {
        return (0, 0, latency, refused_latency, refused);
    };
    let total_scheduled = scheduled_count(work.duration, rate);
    let give_up = started + work.duration + OPEN_LOOP_GRACE;
    let mut idem = work.load.idem_keys();
    let mut next = first;
    let mut pending: VecDeque<(Instant, Message)> = VecDeque::new();
    let mut in_flight: HashMap<RequestId, Instant> = HashMap::new();
    let mut batch_buf: Vec<Message> = Vec::with_capacity(work.batch.max(1));
    let mut batch_dues: Vec<Instant> = Vec::with_capacity(work.batch.max(1));
    let mut fatal = false;

    loop {
        let now = Instant::now();
        if !fatal && !stop.load(Ordering::Relaxed) {
            while next < total_scheduled {
                let due = started + due_after(next, rate);
                if due > now {
                    break;
                }
                let msg = work
                    .load
                    .message(&KeyBuf::new(next + 1, work.load.keys), &mut idem);
                pending.push_back((due, msg));
                next = next.saturating_add(step);
            }
        }
        if !fatal && !pending.is_empty() {
            if work.batch > 1 {
                while !pending.is_empty() {
                    let take = pending.len().min(work.batch);
                    batch_buf.clear();
                    batch_dues.clear();
                    for _ in 0..take {
                        let (due, msg) = pending.pop_front().expect("pending item");
                        batch_dues.push(due);
                        batch_buf.push(msg);
                    }
                    match client.send_batch(&mut batch_buf) {
                        Ok(()) => {
                            for (msg, due) in batch_buf.drain(..).zip(batch_dues.drain(..)) {
                                in_flight.insert(msg.request, due);
                            }
                        }
                        Err(e) if is_would_block_or_timeout(&e) => {
                            while let (Some(due), Some(msg)) = (batch_dues.pop(), batch_buf.pop()) {
                                pending.push_front((due, msg));
                            }
                            break;
                        }
                        Err(_) => {
                            while let (Some(due), Some(msg)) = (batch_dues.pop(), batch_buf.pop()) {
                                pending.push_front((due, msg));
                            }
                            fatal = true;
                            break;
                        }
                    }
                }
            } else {
                while let Some((due, msg)) = pending.pop_front() {
                    match client.send(msg.clone()) {
                        Ok(req) => {
                            in_flight.insert(req, due);
                        }
                        Err(e) if is_would_block_or_timeout(&e) => {
                            pending.push_front((due, msg));
                            break;
                        }
                        Err(_) => {
                            pending.push_front((due, msg));
                            fatal = true;
                            break;
                        }
                    }
                }
            }
        }
        if !fatal && client.unsent() > 0 {
            match client.flush() {
                Ok(()) => {}
                Err(e) if is_would_block_or_timeout(&e) => {}
                Err(_) => fatal = true,
            }
        }
        while !fatal {
            match client.try_recv() {
                Ok(Some(outbound)) => {
                    let Some(due) = in_flight.remove(&outbound.request) else {
                        continue;
                    };
                    let took = due.elapsed().as_nanos() as u64;
                    let why = match outbound.reply {
                        Reply::Accepted { .. } => {
                            latency.record(took);
                            ops += 1;
                            continue;
                        }
                        Reply::Rejected { .. } => "Rejected".to_string(),
                        Reply::Refused(refusal) => format!("{:?}", refusal.code),
                        _ => "Other".to_string(),
                    };
                    refused_latency.record(took);
                    failed += 1;
                    *refused.entry(why).or_default() += 1;
                }
                Ok(None) => break,
                Err(e) if is_would_block_or_timeout(&e) => break,
                Err(_) => {
                    fatal = true;
                    break;
                }
            }
        }
        if fatal
            || (next >= total_scheduled && pending.is_empty() && in_flight.is_empty())
            || Instant::now() >= give_up
            || (stop.load(Ordering::Relaxed) && pending.is_empty() && in_flight.is_empty())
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
    let unsent = pending.len() as u64 + unissued;
    if unsent > 0 {
        failed += unsent;
        *refused.entry("unsent".to_string()).or_default() += unsent;
    }
    if !in_flight.is_empty() {
        let unanswered = in_flight.len() as u64;
        failed += unanswered;
        *refused.entry("unanswered".to_string()).or_default() += unanswered;
    }
    gate.worker_done();
    (ops, failed, latency, refused_latency, refused)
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
                let mut refused_latency = Histogram::new();
                let (mut ops, mut failed) = (0u64, 0u64);
                let mut refused: BTreeMap<String, u64> = BTreeMap::new();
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
                    let took = sent.elapsed().as_nanos() as u64;
                    match status {
                        Ok(200) => {
                            latency.record(took);
                            ops += 1;
                        }
                        Ok(code) => {
                            refused_latency.record(took);
                            failed += 1;
                            *refused.entry(format!("HTTP {code}")).or_default() += 1;
                        }
                        Err(_) => {
                            refused_latency.record(took);
                            failed += 1;
                            *refused.entry("unanswered".to_string()).or_default() += 1;
                            break;
                        }
                    }
                    now = Instant::now();
                }
                (ops, failed, latency, refused_latency, refused)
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
        refused_latency: Histogram::new(),
        at_most: Some(on_their_way_at_most(clients, 1)),
    };
    for worker in workers {
        let (ops, failed, latency, refused_latency, refused) =
            worker.join().expect("a client thread panicked");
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

/// Runs `clients` HTTP/3 connections against `addr` in open-loop mode at `rate`
/// requests/s total for `duration`, timing every response from its scheduled
/// due instant.
pub fn h3_open_loop(
    addr: SocketAddr,
    clients: usize,
    rate: u64,
    load: &Load,
    duration: Duration,
) -> Report {
    let load = *load;
    let rate = rate.max(1);
    let count = clients.max(1);
    let gate = PhaseGate::new(count);
    let mut main_guard = GateGuard::new(&gate);
    let total_scheduled = scheduled_count(duration, rate);
    let workers: Vec<_> = (0..count)
        .map(|c| {
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || {
                let mut guard = GateGuard::new(&gate);
                let mut latency = Histogram::new();
                let mut refused_latency = Histogram::new();
                let (mut ops, mut failed) = (0u64, 0u64);
                let mut refused: BTreeMap<String, u64> = BTreeMap::new();
                let mut client =
                    h3::H3Client::connect(addr, c as u8).expect("could not connect over HTTP/3");
                client
                    .set_nonblocking(true)
                    .expect("non-blocking HTTP/3 socket");
                let Some(started) = gate.worker_ready() else {
                    guard.disarm();
                    return (0, 0, latency, refused_latency, refused);
                };
                let give_up = started + duration + OPEN_LOOP_GRACE;
                let step = count as u64;
                let mut next = c as u64;
                let mut idem = load.idem_keys();
                let body = load.body();
                let mut pending: VecDeque<(Instant, String, Option<IdemKey>)> = VecDeque::new();
                let mut in_flight: HashMap<u64, Instant> = HashMap::new();
                let mut fatal = false;

                loop {
                    let now = Instant::now();
                    if !fatal {
                        while next < total_scheduled {
                            let due = started + due_after(next, rate);
                            if due > now {
                                break;
                            }
                            let path = format!(
                                "/c/{}?key={}",
                                load.name(),
                                KeyBuf::new(next + 1, load.keys).as_str()
                            );
                            pending.push_back((due, path, idem.next_key()));
                            next = next.saturating_add(step);
                        }
                    }
                    while !fatal {
                        let Some((due, path, key)) = pending.pop_front() else {
                            break;
                        };
                        match client.try_start_post(&path, &body, key) {
                            Ok(Some(stream_id)) => {
                                in_flight.insert(stream_id, due);
                            }
                            Ok(None) => {
                                pending.push_front((due, path, key));
                                break;
                            }
                            Err(_) => {
                                pending.push_front((due, path, key));
                                fatal = true;
                                break;
                            }
                        }
                    }
                    if !fatal && client.step_nonblocking().is_err() {
                        fatal = true;
                    }
                    for (stream_id, code) in client.take_finished() {
                        let Some(due) = in_flight.remove(&stream_id) else {
                            continue;
                        };
                        let took = due.elapsed().as_nanos() as u64;
                        if code == 200 {
                            latency.record(took);
                            ops += 1;
                        } else {
                            refused_latency.record(took);
                            failed += 1;
                            *refused.entry(format!("HTTP {code}")).or_default() += 1;
                        }
                    }
                    if fatal
                        || (next >= total_scheduled && pending.is_empty() && in_flight.is_empty())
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
                let unsent = pending.len() as u64 + unissued;
                if unsent > 0 {
                    failed += unsent;
                    *refused.entry("unsent".to_string()).or_default() += unsent;
                }
                if !in_flight.is_empty() {
                    let unanswered = in_flight.len() as u64;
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
            let _ = worker.join().expect("a client thread panicked");
        }
        panic!("an HTTP/3 client thread exited before becoming ready");
    }
    let started = gate.release_start();
    if !gate.wait_all_done() {
        main_guard.disarm();
        for worker in workers {
            let _ = worker.join().expect("a client thread panicked");
        }
        panic!("an HTTP/3 client thread exited before completing the run");
    }
    let elapsed = started.elapsed();
    gate.release_finish();
    main_guard.disarm();

    let mut report = Report {
        name: format!("h3 open loop: {rate}/s across {count} HTTP/3 clients, {load}"),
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
            worker.join().expect("a client thread panicked");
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
        let mut args = args.into_iter().peekable();
        while let Some(arg) = args.next() {
            if let Some(name) = arg.strip_prefix("--") {
                let value = match args.peek() {
                    Some(next) if !next.starts_with("--") => args.next().unwrap_or_default(),
                    _ => String::new(),
                };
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

    /// Whether `--name` is `on` (or given bare without a value), or `default`
    /// when it is not given. Panics on any other value, so that a mistyped
    /// option does not run another benchmark than the one asked for.
    pub fn switch(&self, name: &str, default: bool) -> bool {
        match self.get(name) {
            None => default,
            Some("on" | "") => true,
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
            refused_latency: Histogram::new(),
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
            let (ops, failed, latency, refused_latency, refused) = keep_on_their_way_from(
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
            assert_eq!(refused_latency.count(), 0, "depth {depth}");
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

    #[test]
    fn task_stat_and_schedstat_parsers_handle_comm_with_spaces_and_parens() {
        let line = "4201 (zr-part-0) R 1 4200 4200 0 -1 4194304 12 0 0 0 150 35 0 0 20 0 5 0 99";
        assert_eq!(parse_task_stat(line), Some(("zr-part-0", 150, 35)));

        let tricky = "9999 (my (weird) thread) S 1 9 9 0 -1 0 0 0 0 0 42 7 0 0 20 0 1 0 1";
        assert_eq!(parse_task_stat(tricky), Some(("my (weird) thread", 42, 7)));

        assert_eq!(parse_task_stat("bad line without parens"), None);
        assert_eq!(parse_task_stat("1 )("), None);
        assert_eq!(parse_task_stat("1 (short) S 1 2"), None);

        assert_eq!(
            parse_schedstat_nanos("123456789 98765 42\n"),
            Some(123_456_789)
        );
        assert_eq!(parse_schedstat_nanos(""), None);
        assert_eq!(parse_schedstat_nanos("notanumber 0 0"), None);
    }

    #[test]
    fn server_thread_cpu_delta_prefers_schedstat_when_present_and_falls_back_to_ticks() {
        let before = ServerThreadCpu {
            partition_threads: 4,
            partition_user_ticks: 10,
            partition_system_ticks: 5,
            partition_exec_nanos: Some(150_000_000),
            edge_threads: 1,
            edge_user_ticks: 2,
            edge_system_ticks: 3,
            edge_exec_nanos: Some(50_000_000),
        };
        let after = ServerThreadCpu {
            partition_threads: 4,
            partition_user_ticks: 25,
            partition_system_ticks: 8,
            partition_exec_nanos: Some(330_500_000),
            edge_threads: 1,
            edge_user_ticks: 4,
            edge_system_ticks: 4,
            edge_exec_nanos: Some(80_250_000),
        };
        let diff = after.delta(&before);
        assert!(diff.uses_schedstat());
        assert_eq!(diff.partition_user_ms(), 150);
        assert_eq!(diff.partition_system_ms(), 30);
        assert_eq!(diff.edge_user_ms(), 20);
        assert_eq!(diff.edge_system_ms(), 10);
        assert!((diff.partition_ms() - 180.5).abs() < 1e-6);
        assert!((diff.edge_ms() - 30.25).abs() < 1e-6);
        assert!((diff.total_ms() - 210.75).abs() < 1e-6);

        let ticks_only = ServerThreadCpu {
            partition_exec_nanos: None,
            edge_exec_nanos: None,
            ..after
        }
        .delta(&ServerThreadCpu {
            partition_exec_nanos: None,
            edge_exec_nanos: None,
            ..before
        });
        assert!(!ticks_only.uses_schedstat());
        assert!((ticks_only.partition_ms() - 180.0).abs() < 1e-6);
        assert!((ticks_only.edge_ms() - 30.0).abs() < 1e-6);
        assert!((ticks_only.total_ms() - 210.0).abs() < 1e-6);
    }
}
