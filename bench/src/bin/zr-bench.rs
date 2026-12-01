//! Runs the benchmarks.
//!
//! ```text
//! zr-bench [closed|open|network|h3|allocs|cluster|all] [--partitions 4] [--seconds 5]
//!          [--threads 4] [--depth 64] [--rate 100000] [--senders 2]
//!          [--clients 16] [--edges 1] [--batch N] [--keys 10000]
//!          [--dir PATH] [--sync full|os] [--uring on|off]
//!          [--ring deferred|single|coop|plain] [--direct-io on|off]
//!          [--shared-flush on|off] [--bell on|off]
//! ```
//!
//! `--depth` is how many commands each caller keeps on their way: 64 unless
//! given in the closed loop, and 1 unless given for each client of
//! `network`. With `--batch`, the clients of `network` send their commands
//! that many to a frame, as one batch; without it, one to a frame.
//!
//! The open loop deals its commands to `--senders` threads, so that its own
//! sending does not set the rate it reaches.
//!
//! Each run prints its commands and its rate, a line of latencies with
//! their mean and how many there were, and the mean latency times the
//! rate: how many commands were on their way at a time, as the clock saw
//! them. A run that keeps a number of commands on their way cannot show
//! more than that number, and one caller with one command at a time shows
//! a little under 1 now that the clock covers the whole of each call
//! (DX10001, DX10002).
//!
//! Without `--dir` the log is kept in memory, which measures the engine
//! alone. With it, every acknowledgement waits for the disk, and the
//! options after it say how the log is written. By default: with io_uring
//! on Linux (`--uring off`: a helper thread per file), on rings set up for
//! one thread with deferred task running (`--ring plain`: set up as they
//! were before there was a choice, D405), through the page cache
//! (`--direct-io on`: past it, D404), and with a full flush of its own
//! for each write (`--shared-flush on`: flushes shared between the
//! partitions, on macOS, D407). By default a partition whose write is on
//! its way sleeps in its log until the write ends or a sender rings its
//! bell; `--bell off` has it nap, as before there were bells (D406).
//!
//! Each run ends with what the storage did and how the partitions slept,
//! counted from the start, so that a comparison can see that its options
//! took effect. With `--dir`, each loop of `closed` and `open` is followed
//! by what the storage did during that loop alone: its write-and-syncs, and
//! the shared full flushes made for them, with how many each served.
//!
//! `h3` is run only when it is asked for: `all` leaves it out.
//!
//! `cluster` is run only when it is asked for, too. It starts a new
//! replication group of three nodes in this process, each with
//! `--partitions` partitions, whose replicas talk over TCP on the loopback
//! interface, and runs the closed loop against it: `--threads` callers in
//! this process keep `--depth` commands each on their way, each sent to
//! the primary of its partition, and an answer means a majority of the
//! group has the command. With `--dir`, node `n` keeps its partitions in
//! `PATH/node<n>`, written as the options after `--dir` say, and a
//! directory a run left is taken up where that run ended.
//!
//! `allocs` counts the heap allocations made per command, on every thread,
//! while one caller keeps 64 commands on their way. It counts once the
//! runtime is warm for that load, on the same thread and at the same depth:
//! the caller has sent a command to every key and gone on for half a second
//! more. The count includes the caller's own, and it makes none (D252).

#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use zero_rs_bench::{
    Args, Caller, LocalGroup, REPLICAS, closed_loop, group_loop, h3, network, open_loop,
};
use zr_base::alloc::Counting;
use zr_io::{RingSetup, StdDir, StdOptions, StdStats, SyncMode};
use zr_runtime::{DirStorage, Handle, Runtime, Sleeps};
use zr_server::{Protocol, Server, TlsSettings};
use zr_testkit::Ledger;

/// Counts allocations for the `allocs` run; otherwise the cost is one load
/// of a flag that never changes.
#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

fn main() {
    let args = Args::parse();
    let what = args
        .words
        .first()
        .map(String::as_str)
        .unwrap_or("all")
        .to_string();
    if what == "cluster" {
        cluster(&args);
        return;
    }
    let partitions: u32 = args.num("partitions", 4);
    let seconds: f64 = args.num("seconds", 5.0);
    let duration = Duration::from_secs_f64(seconds);
    let keys: u64 = args.num("keys", 10_000);

    let bell = args.switch("bell", true);
    let builder = Runtime::builder(Ledger)
        .partitions(partitions)
        .configure(|cfg| cfg.bell = bell);
    let (builder, storage, dir) = match args.get("dir") {
        Some(path) => {
            let options = std_options(&args);
            let dir = StdDir::open(path, options).expect("the directory did not open");
            let storage = describe(path, &options);
            (
                builder.storage(DirStorage::new(dir.clone())),
                storage,
                Some(dir),
            )
        }
        None => (builder.memory(), "memory".to_string(), None),
    };
    let runtime = builder.start().expect("the runtime did not start");
    let handle = runtime.handle();
    println!(
        "zero-rs {}: {partitions} partitions, bells {}, storage {storage}",
        env!("CARGO_PKG_VERSION"),
        on(bell)
    );

    // Warm up: threads, caches and the first allocations.
    let _ = closed_loop(&handle, 1, 16, keys, Duration::from_millis(300));

    if what == "closed" || what == "all" {
        let threads = args.num("threads", 4);
        let depth = args.num("depth", 64);
        let before = stats(dir.as_deref(), &handle);
        println!("{}", closed_loop(&handle, threads, depth, keys, duration));
        storage_in_loop(dir.as_deref(), &handle, before);
        let before = stats(dir.as_deref(), &handle);
        println!("{}", closed_loop(&handle, 1, 1, keys, duration));
        storage_in_loop(dir.as_deref(), &handle, before);
    }
    if what == "open" || what == "all" {
        let rate = args.num("rate", 100_000);
        let senders = args.num("senders", 2);
        let before = stats(dir.as_deref(), &handle);
        println!("{}", open_loop(&handle, rate, keys, duration, senders));
        storage_in_loop(dir.as_deref(), &handle, before);
    }
    if what == "allocs" || what == "all" {
        let mut caller = Caller::new(&handle, 64, keys);
        caller.warm_up();
        ALLOCATOR.start();
        let (commands, failed) = caller.run(duration.min(Duration::from_secs(2)));
        let allocations = ALLOCATOR.stop();
        println!("allocations: one caller x 64 on their way, {keys} keys");
        println!(
            "  {} allocations for {} commands: {:.2} per command",
            allocations,
            commands,
            allocations as f64 / commands.max(1) as f64
        );
        if failed > 0 {
            println!("  {failed} of the commands were not accepted");
        }
    }
    if what == "network" || what == "all" {
        let clients = args.num("clients", 16);
        let depth = args.num("depth", 1);
        let batch = args.num("batch", 0);
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, "127.0.0.1:0".parse().expect("address"))
            .configure(|c| c.edges = args.num("edges", 1))
            .start()
            .expect("the server did not start");
        let addr = server.addr(Protocol::Native).expect("a native listener");
        let _ = network(addr, 1, keys, Duration::from_millis(300), depth, batch);
        println!("{}", network(addr, 1, keys, duration, depth, batch));
        println!("{}", network(addr, clients, keys, duration, depth, batch));
        server.shutdown();
    }
    if what == "h3" {
        let clients = args.num("clients", 16);
        let server = Server::builder(&runtime)
            .tls(TlsSettings::self_signed(&["localhost"]).expect("a certificate"))
            .listen(Protocol::Http3, "127.0.0.1:0".parse().expect("address"))
            .configure(|c| c.edges = args.num("edges", 1))
            .start()
            .expect("the server did not start");
        let addr = server.addr(Protocol::Http3).expect("an HTTP/3 listener");
        let _ = h3(addr, 1, keys, Duration::from_millis(300));
        println!("{}", h3(addr, 1, keys, duration));
        println!("{}", h3(addr, clients, keys, duration));
        server.shutdown();
    }
    if let Some(dir) = &dir {
        print_storage("storage", dir);
    }
    let mut sleeps = Sleeps::default();
    for p in 0..partitions {
        let s = handle.sleeps(p);
        sleeps.parked += s.parked;
        sleeps.naps += s.naps;
        sleeps.in_ring += s.in_ring;
        sleeps.rung += s.rung;
    }
    let (waited, ran_out) = waits(&handle);
    println!(
        "sleeps: {} parked, {} naps while a write was on its way, {} in the log, {} bells rung; {waited} writes held back for more commands, {ran_out} of them until the wait ran out",
        sleeps.parked, sleeps.naps, sleeps.in_ring, sleeps.rung
    );
    drop(handle);
    runtime.shutdown();
}

/// What the storage has done so far, if the log is on disk, and the writes
/// the partitions held back for more commands ([`waits`]).
fn stats(dir: Option<&StdDir>, handle: &Handle<Ledger>) -> (StdStats, (u64, u64)) {
    (dir.map(StdDir::stats).unwrap_or_default(), waits(handle))
}

/// The writes the partitions have held back for more commands so far, and
/// of those the ones whose wait ran out.
fn waits(handle: &Handle<Ledger>) -> (u64, u64) {
    (0..handle.partitions()).fold((0, 0), |(waited, ran_out), p| {
        let engine = handle.stats_snapshot(p).unwrap_or_default().engine;
        (waited + engine.gathers, ran_out + engine.gather_timeouts)
    })
}

/// Prints what the storage did during one loop, from `before` on: its
/// write-and-syncs, the full flushes shared between them, and the writes
/// held back for more commands.
fn storage_in_loop(dir: Option<&StdDir>, handle: &Handle<Ledger>, before: (StdStats, (u64, u64))) {
    let Some(dir) = dir else {
        return;
    };
    let (before, held) = before;
    let after = dir.stats();
    let now = waits(handle);
    let held = format!(
        "{} held back for more commands, {} of them until the wait ran out",
        now.0 - held.0,
        now.1 - held.1
    );
    let writes = (after.direct_writes + after.paired_writes + after.thread_writes)
        - (before.direct_writes + before.paired_writes + before.thread_writes);
    let flushes = after.shared_flushes - before.shared_flushes;
    if flushes == 0 {
        println!("  storage in this loop: {writes} write-and-syncs; {held}");
        return;
    }
    let waits = after.shared_flush_waits - before.shared_flush_waits;
    println!(
        "  storage in this loop: {writes} write-and-syncs; {flushes} shared full flushes for {waits} of them, {:.2} each, {} after waiting for others, {} until the wait ran out; {held}",
        waits as f64 / flushes as f64,
        after.shared_flush_gathers - before.shared_flush_gathers,
        after.shared_flush_gather_timeouts - before.shared_flush_gather_timeouts,
    );
}

/// Runs a group of three nodes in this process, and the closed loop
/// against it.
fn cluster(args: &Args) {
    let partitions: u32 = args.num("partitions", 4);
    let duration = Duration::from_secs_f64(args.num("seconds", 5.0));
    let keys: u64 = args.num("keys", 10_000);
    let (dirs, storage) = match args.get("dir") {
        Some(path) => {
            let options = std_options(args);
            let dirs: Vec<Arc<StdDir>> = (0..REPLICAS)
                .map(|node| {
                    StdDir::open(Path::new(path).join(format!("node{node}")), options)
                        .expect("the directory did not open")
                })
                .collect();
            (dirs, describe(&format!("{path}/node<n>"), &options))
        }
        None => (Vec::new(), "memory".to_string()),
    };
    let group = LocalGroup::start(partitions, &dirs).expect("the group did not start");
    println!(
        "zero-rs {}: a group of {REPLICAS} on the loopback interface, {partitions} partitions, storage {storage}",
        env!("CARGO_PKG_VERSION"),
    );
    let primaries = group
        .wait_ready(Duration::from_secs(30))
        .expect("the group did not become ready");
    println!("primaries of the partitions, by node: {primaries:?}");

    // Warm up, as the other runs do.
    let _ = group_loop(&group, 1, 16, keys, Duration::from_millis(300));
    let threads = args.num("threads", 4);
    let depth = args.num("depth", 64);
    println!("{}", group_loop(&group, threads, depth, keys, duration));
    println!("{}", group_loop(&group, 1, 1, keys, duration));
    for (node, dir) in dirs.iter().enumerate() {
        print_storage(&format!("storage of node {node}"), dir);
    }
    let s = group.link_stats();
    println!(
        "links: {} messages sent, {} received, {} dropped; {} connections made, {} refused",
        s.sent, s.received, s.dropped, s.connects, s.refused
    );
    group.shutdown();
}

/// How the files under `--dir` are written, from the options that follow
/// it.
fn std_options(args: &Args) -> StdOptions {
    StdOptions {
        sync: match args.get("sync").unwrap_or("full") {
            "os" => SyncMode::Os,
            _ => SyncMode::Full,
        },
        uring: args.switch("uring", true),
        ring: match args.get("ring").unwrap_or("deferred") {
            "deferred" => RingSetup::Deferred,
            "single" => RingSetup::SingleIssuer,
            "coop" => RingSetup::Cooperative,
            "plain" => RingSetup::Plain,
            other => panic!("--ring {other}: deferred, single, coop or plain"),
        },
        direct_io: args.switch("direct-io", false),
        shared_full_flush: args.switch("shared-flush", false),
    }
}

/// The storage at `path` with `options`, as a run's first line names it.
fn describe(path: &str, options: &StdOptions) -> String {
    format!(
        "{path}, sync {:?}, io_uring {}, ring {:?}, direct I/O {}, shared full flushes {}",
        options.sync,
        on(options.uring),
        options.ring,
        on(options.direct_io),
        on(options.shared_full_flush),
    )
}

/// What the storage of `dir` did, on a line that starts with `what`.
fn print_storage(what: &str, dir: &StdDir) {
    let s = dir.stats();
    println!(
        "{what}: {} writes past the page cache, {} as a write and a sync on a ring, {} by helper threads; {} files asked to write past the page cache wrote through it; rings set up plain {}, cooperative {}, single issuer {}, deferred {}; {} shared full flushes for {} write-and-syncs, {} of them after waiting for others, {} until the wait ran out",
        s.direct_writes,
        s.paired_writes,
        s.thread_writes,
        s.direct_refused,
        s.rings[RingSetup::Plain as usize],
        s.rings[RingSetup::Cooperative as usize],
        s.rings[RingSetup::SingleIssuer as usize],
        s.rings[RingSetup::Deferred as usize],
        s.shared_flushes,
        s.shared_flush_waits,
        s.shared_flush_gathers,
        s.shared_flush_gather_timeouts,
    );
}

/// How a switch is written on the command line.
fn on(switch: bool) -> &'static str {
    if switch { "on" } else { "off" }
}
