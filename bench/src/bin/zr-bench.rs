//! Runs the benchmarks.
//!
//! ```text
//! zr-bench [closed|open|network|h3|allocs|cluster|all] [--partitions 4] [--seconds 5]
//!          [--threads 4] [--depth 64] [--rate 100000] [--senders 2]
//!          [--clients 16] [--edges 1] [--batch N] [--keys 10000]
//!          [--payload BYTES] [--idem on|off] [--subscribers N]
//!          [--dir PATH] [--sync full|os] [--uring on|off]
//!          [--ring deferred|single|coop|plain] [--direct-io on|off]
//!          [--shared-flush on|off] [--bell on|off]
//! ```
//!
//! `--duration` is another name for `--seconds`. A run or an option that
//! there is none of is refused, so that a mistyped line does not run
//! another benchmark than the one asked for.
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
//! a little under 1 once the clock covers the whole of each call (DX10001,
//! DX10002).
//!
//! `--payload` gives every command that many bytes to carry: the command
//! is then the ledger's `memo`, a deposit of 1 whose record keeps the
//! bytes, and not a plain deposit. `--idem on` gives every command an
//! idempotency key of its own, so that its partition remembers the command
//! and its reply. `--subscribers` subscribes that many times to every key,
//! in this process, before the first loop; one thread reads what the
//! subscriptions are sent, which for each command is the ledger's notice
//! of the deposit and not the payload. Left out, the three leave the load
//! what it always was: plain deposits, no idempotency keys, no subscribers
//! (DX10004). With any of them, each loop is followed by what its load
//! came to: the records written, the commands answered as duplicates,
//! which a run has none of, the commands remembered, and what the
//! subscribers were sent and took. A subscriber that reads too slowly is
//! dropped as lagging, and the line says how many were.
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
//! directory a run left is taken up where that run ended. Its subscribers
//! subscribe at the primary of each key's partition.
//!
//! `allocs` counts the heap allocations made per command, on every thread,
//! while one caller keeps 64 commands on their way. It counts once the
//! runtime is warm for that load, on the same thread and at the same depth:
//! the caller has sent a command to every key and gone on for half a second
//! more. The count includes the caller's own, and it makes none (D252),
//! unless its commands carry a payload: that is one allocation each.

#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use zero_rs_bench::{
    Args, Caller, Counted, Listeners, Load, LocalGroup, Options, REPLICAS, closed_loop, group_loop,
    h3, network, open_loop,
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

/// How long the items of a loop may take to reach the thread that reads
/// the subscriptions, before the loop's load is printed without them.
const SETTLE: Duration = Duration::from_secs(1);

fn main() {
    let args = Args::parse();
    let options = Options::from_args(&args);
    if options.what == "cluster" {
        cluster(&args, &options);
        return;
    }
    let what = options.what.as_str();
    let partitions = options.partitions;
    let duration = options.duration();
    let load = options.load;

    let bell = options.bell;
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
    let subscribers = subscribe(&options, |_| &handle);
    let listeners = subscribers.as_ref();

    // Warm up: threads, caches and the first allocations.
    let _ = closed_loop(&handle, 1, 16, &load, Duration::from_millis(300));

    if what == "closed" || what == "all" {
        let threads = options.threads;
        let depth = options.closed_depth();
        let before = stats(dir.as_deref(), &handle);
        let began = so_far(Counted::of(&handle), listeners);
        println!("{}", closed_loop(&handle, threads, depth, &load, duration));
        load_in_loop(&load, listeners, began, Counted::of(&handle));
        storage_in_loop(dir.as_deref(), &handle, before);
        let before = stats(dir.as_deref(), &handle);
        let began = so_far(Counted::of(&handle), listeners);
        println!("{}", closed_loop(&handle, 1, 1, &load, duration));
        load_in_loop(&load, listeners, began, Counted::of(&handle));
        storage_in_loop(dir.as_deref(), &handle, before);
    }
    if what == "open" || what == "all" {
        let before = stats(dir.as_deref(), &handle);
        let began = so_far(Counted::of(&handle), listeners);
        println!(
            "{}",
            open_loop(&handle, options.rate, &load, duration, options.senders)
        );
        load_in_loop(&load, listeners, began, Counted::of(&handle));
        storage_in_loop(dir.as_deref(), &handle, before);
    }
    if what == "allocs" || what == "all" {
        let mut caller = Caller::new(&handle, 64, &load);
        caller.warm_up();
        ALLOCATOR.start();
        let (commands, failed) = caller.run(duration.min(Duration::from_secs(2)));
        let allocations = ALLOCATOR.stop();
        println!("allocations: one caller x 64 on their way, {load}");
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
        let clients = options.clients;
        let depth = options.network_depth();
        let batch = options.batch;
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, "127.0.0.1:0".parse().expect("address"))
            .configure(|c| c.edges = options.edges)
            .start()
            .expect("the server did not start");
        let addr = server.addr(Protocol::Native).expect("a native listener");
        let _ = network(addr, 1, &load, Duration::from_millis(300), depth, batch);
        let began = so_far(Counted::of(&handle), listeners);
        println!("{}", network(addr, 1, &load, duration, depth, batch));
        load_in_loop(&load, listeners, began, Counted::of(&handle));
        let began = so_far(Counted::of(&handle), listeners);
        println!("{}", network(addr, clients, &load, duration, depth, batch));
        load_in_loop(&load, listeners, began, Counted::of(&handle));
        server.shutdown();
    }
    if what == "h3" {
        let clients = options.clients;
        let server = Server::builder(&runtime)
            .tls(TlsSettings::self_signed(&["localhost"]).expect("a certificate"))
            .listen(Protocol::Http3, "127.0.0.1:0".parse().expect("address"))
            .configure(|c| c.edges = options.edges)
            .start()
            .expect("the server did not start");
        let addr = server.addr(Protocol::Http3).expect("an HTTP/3 listener");
        let _ = h3(addr, 1, &load, Duration::from_millis(300));
        let began = so_far(Counted::of(&handle), listeners);
        println!("{}", h3(addr, 1, &load, duration));
        load_in_loop(&load, listeners, began, Counted::of(&handle));
        let began = so_far(Counted::of(&handle), listeners);
        println!("{}", h3(addr, clients, &load, duration));
        load_in_loop(&load, listeners, began, Counted::of(&handle));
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
    drop(subscribers);
    drop(handle);
    runtime.shutdown();
}

/// Subscribes `--subscribers` times to every key of the load, if the
/// command line asks for any, each through the handle that `handle_of`
/// gives for the key.
fn subscribe<'a>(
    options: &Options,
    handle_of: impl Fn(&[u8]) -> &'a Handle<Ledger>,
) -> Option<Listeners> {
    if options.subscribers == 0 {
        return None;
    }
    let listeners = Listeners::start(options.load.keys, options.subscribers, handle_of)
        .expect("the subscriptions were not made");
    println!(
        "subscribers: {} to each of {} keys, {} subscriptions read by one thread of this process",
        options.subscribers,
        options.load.keys,
        listeners.subscriptions()
    );
    Some(listeners)
}

/// What the engines have counted, and what the subscribers have taken, so
/// far: taken when a loop begins, for [`load_in_loop`]. The thread that
/// reads the subscriptions is first given a moment to take what the loops
/// before left for it, so that the loop is not counted with their items.
fn so_far(engines: Counted, listeners: Option<&Listeners>) -> (Counted, u64) {
    let taken = listeners.map_or(0, |listeners| {
        listeners.wait_delivered(engines.pushes, SETTLE)
    });
    (engines, taken)
}

/// Prints what the load of one loop came to, from when it `began` to
/// `now`, where it is not the plain load without subscribers: the records
/// written, the commands answered as duplicates and the commands
/// remembered, and with subscribers, what they were sent and what they
/// took. A count that is lower now than when the loop began, which a group
/// whose primary moved can show, is printed as 0.
fn load_in_loop(load: &Load, listeners: Option<&Listeners>, began: (Counted, u64), now: Counted) {
    if load.is_plain() && listeners.is_none() {
        return;
    }
    let (before, taken_before) = began;
    let mut line = format!(
        "  load in this loop: {} records, {} answered as duplicates, {} remembered now",
        now.records.saturating_sub(before.records),
        now.duplicates.saturating_sub(before.duplicates),
        now.remembered
    );
    if let Some(listeners) = listeners {
        // The thread that reads the subscriptions takes a loop's last
        // items a moment after the loop ends.
        let items = now.pushes.saturating_sub(before.pushes);
        let taken = listeners
            .wait_delivered(taken_before + items, SETTLE)
            .saturating_sub(taken_before);
        line.push_str(&format!(
            "; {items} items for {} subscriptions, {taken} of them taken, {} subscribers dropped as lagging",
            now.subscriptions,
            now.lagged.saturating_sub(before.lagged)
        ));
    }
    println!("{line}");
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
fn cluster(args: &Args, options: &Options) {
    let partitions = options.partitions;
    let duration = options.duration();
    let load = options.load;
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
    let subscribers = subscribe(options, |key| group.handle_for(key));
    let listeners = subscribers.as_ref();

    // Warm up, as the other runs do.
    let _ = group_loop(&group, 1, 16, &load, Duration::from_millis(300));
    let threads = options.threads;
    let depth = options.closed_depth();
    let began = so_far(group.counted(), listeners);
    println!("{}", group_loop(&group, threads, depth, &load, duration));
    load_in_loop(&load, listeners, began, group.counted());
    let began = so_far(group.counted(), listeners);
    println!("{}", group_loop(&group, 1, 1, &load, duration));
    load_in_loop(&load, listeners, began, group.counted());
    for (node, dir) in dirs.iter().enumerate() {
        print_storage(&format!("storage of node {node}"), dir);
    }
    let s = group.link_stats();
    println!(
        "links: {} messages sent, {} received, {} dropped; {} connections made, {} refused",
        s.sent, s.received, s.dropped, s.connects, s.refused
    );
    drop(subscribers);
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
