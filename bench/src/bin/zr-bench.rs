//! Runs the benchmarks.
//!
//! ```text
//! zr-bench [closed|open|network|h3|allocs|all] [--partitions 4] [--seconds 5]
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
//! Without `--dir` the log is kept in memory, which measures the engine
//! alone. With it, every acknowledgement waits for the disk, and the
//! options after it say how the log is written. By default: with io_uring
//! on Linux (`--uring off`: a helper thread per file), on rings set up for
//! one thread with deferred task running (`--ring plain`: set up as they
//! were before there was a choice, DX0605), through the page cache
//! (`--direct-io on`: past it, DX0604), and with a full flush of its own
//! for each write (`--shared-flush on`: flushes shared between the
//! partitions, on macOS, DX0607). By default a partition whose write is on
//! its way sleeps in its log until the write ends or a sender rings its
//! bell; `--bell off` has it nap, as before there were bells (DX0606).
//!
//! Each run ends with what the storage did and how the partitions slept,
//! counted from the start, so that a comparison can see that its options
//! took effect. With `--dir`, each loop of `closed` and `open` is followed
//! by what the storage did during that loop alone: its write-and-syncs, and
//! the shared full flushes made for them, with how many each served.
//!
//! `h3` is run only when it is asked for: `all` leaves it out.
//!
//! `allocs` counts the heap allocations made per command, on every thread,
//! while one caller keeps 64 commands on their way. It counts once the
//! runtime is warm for that load, on the same thread and at the same depth:
//! the caller has sent a command to every key and gone on for half a second
//! more. The count includes the caller's own, and it makes none (DX0107).

#![forbid(unsafe_code)]

use std::time::Duration;

use zero_rs_bench::{Args, Caller, closed_loop, h3, network, open_loop};
use zr_base::alloc::Counting;
use zr_io::{RingSetup, StdDir, StdOptions, StdStats, SyncMode};
use zr_runtime::{DirStorage, Runtime, Sleeps};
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
            let options = StdOptions {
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
            };
            let dir = StdDir::open(path, options).expect("the directory did not open");
            let storage = format!(
                "{path}, sync {:?}, io_uring {}, ring {:?}, direct I/O {}, shared full flushes {}",
                options.sync,
                on(options.uring),
                options.ring,
                on(options.direct_io),
                on(options.shared_full_flush),
            );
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
        let before = stats(dir.as_deref());
        println!("{}", closed_loop(&handle, threads, depth, keys, duration));
        storage_in_loop(dir.as_deref(), before);
        let before = stats(dir.as_deref());
        println!("{}", closed_loop(&handle, 1, 1, keys, duration));
        storage_in_loop(dir.as_deref(), before);
    }
    if what == "open" || what == "all" {
        let rate = args.num("rate", 100_000);
        let senders = args.num("senders", 2);
        let before = stats(dir.as_deref());
        println!("{}", open_loop(&handle, rate, keys, duration, senders));
        storage_in_loop(dir.as_deref(), before);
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
        let s = dir.stats();
        println!(
            "storage: {} writes past the page cache, {} as a write and a sync on a ring, {} by helper threads; {} files asked to write past the page cache wrote through it; rings set up plain {}, cooperative {}, single issuer {}, deferred {}; {} shared full flushes for {} write-and-syncs, {} of them after waiting for others, {} until the wait ran out",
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
    let mut sleeps = Sleeps::default();
    for p in 0..partitions {
        let s = handle.sleeps(p);
        sleeps.parked += s.parked;
        sleeps.naps += s.naps;
        sleeps.in_ring += s.in_ring;
        sleeps.rung += s.rung;
    }
    println!(
        "sleeps: {} parked, {} naps while a write was on its way, {} in the log, {} bells rung",
        sleeps.parked, sleeps.naps, sleeps.in_ring, sleeps.rung
    );
    drop(handle);
    runtime.shutdown();
}

/// What the storage has done so far, if the log is on disk.
fn stats(dir: Option<&StdDir>) -> StdStats {
    dir.map(StdDir::stats).unwrap_or_default()
}

/// Prints what the storage did during one loop, from `before` on: its
/// write-and-syncs, and the full flushes shared between them.
fn storage_in_loop(dir: Option<&StdDir>, before: StdStats) {
    let Some(dir) = dir else {
        return;
    };
    let after = dir.stats();
    let writes = (after.direct_writes + after.paired_writes + after.thread_writes)
        - (before.direct_writes + before.paired_writes + before.thread_writes);
    let flushes = after.shared_flushes - before.shared_flushes;
    if flushes == 0 {
        println!("  storage in this loop: {writes} write-and-syncs");
        return;
    }
    let waits = after.shared_flush_waits - before.shared_flush_waits;
    println!(
        "  storage in this loop: {writes} write-and-syncs; {flushes} shared full flushes for {waits} of them, {:.2} each, {} after waiting for others, {} until the wait ran out",
        waits as f64 / flushes as f64,
        after.shared_flush_gathers - before.shared_flush_gathers,
        after.shared_flush_gather_timeouts - before.shared_flush_gather_timeouts,
    );
}

/// How a switch is written on the command line.
fn on(switch: bool) -> &'static str {
    if switch { "on" } else { "off" }
}
