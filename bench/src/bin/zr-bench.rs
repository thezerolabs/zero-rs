//! Runs the benchmarks.
//!
//! ```text
//! zr-bench [closed|open|network|h3|allocs|all] [--partitions 4] [--seconds 5]
//!          [--threads 4] [--depth 64] [--rate 100000] [--senders 2]
//!          [--clients 16] [--edges 1] [--batch N] [--keys 10000]
//!          [--dir PATH] [--sync full|os]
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
//! alone. With it, every acknowledgement waits for the disk.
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
use zr_io::{StdOptions, SyncMode};
use zr_runtime::Runtime;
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

    let builder = Runtime::builder(Ledger).partitions(partitions);
    let (builder, storage) = match args.get("dir") {
        Some(dir) => {
            let sync = match args.get("sync").unwrap_or("full") {
                "os" => SyncMode::Os,
                _ => SyncMode::Full,
            };
            let options = StdOptions {
                sync,
                ..StdOptions::default()
            };
            (
                builder.dir_with(dir, options),
                format!("{dir}, sync {sync:?}"),
            )
        }
        None => (builder.memory(), "memory".to_string()),
    };
    let runtime = builder.start().expect("the runtime did not start");
    let handle = runtime.handle();
    println!(
        "zero-rs {}: {partitions} partitions, storage {storage}",
        env!("CARGO_PKG_VERSION")
    );

    // Warm up: threads, caches and the first allocations.
    let _ = closed_loop(&handle, 1, 16, keys, Duration::from_millis(300));

    if what == "closed" || what == "all" {
        let threads = args.num("threads", 4);
        let depth = args.num("depth", 64);
        println!("{}", closed_loop(&handle, threads, depth, keys, duration));
        println!("{}", closed_loop(&handle, 1, 1, keys, duration));
    }
    if what == "open" || what == "all" {
        let rate = args.num("rate", 100_000);
        let senders = args.num("senders", 2);
        println!("{}", open_loop(&handle, rate, keys, duration, senders));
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
    drop(handle);
    runtime.shutdown();
}
