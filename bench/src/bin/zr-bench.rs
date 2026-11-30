//! Runs the benchmarks.
//!
//! ```text
//! zr-bench [closed|open|network|allocs|all] [--partitions 4] [--seconds 5]
//!          [--threads 4] [--depth 64] [--rate 100000] [--clients 16]
//!          [--keys 10000] [--dir PATH] [--sync full|os]
//! ```
//!
//! Without `--dir` the log is kept in memory, which measures the engine
//! alone. With it, every acknowledgement waits for the disk.
//!
//! `allocs` counts the heap allocations made per command, on every thread,
//! while one caller keeps 64 commands on their way. The count includes the
//! caller's own: the key it formats for each command.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use zero_rs_bench::{Args, closed_loop, network, open_loop};
use zr_io::{StdOptions, SyncMode};
use zr_runtime::Runtime;
use zr_server::{Protocol, Server};
use zr_testkit::Ledger;

/// The system allocator, counting allocations while `COUNTING` is set. When
/// it is not, the cost is one load of a flag that never changes.
struct Counting;

static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

// SAFETY: every call is passed on to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: the caller's guarantees are passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: the caller's guarantees are passed on.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: the caller's guarantees are passed on.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's guarantees are passed on.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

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
        println!("{}", open_loop(&handle, rate, keys, duration));
    }
    if what == "allocs" || what == "all" {
        ALLOCATIONS.store(0, Ordering::Relaxed);
        COUNTING.store(true, Ordering::Relaxed);
        let report = closed_loop(&handle, 1, 64, keys, duration.min(Duration::from_secs(2)));
        COUNTING.store(false, Ordering::Relaxed);
        let allocations = ALLOCATIONS.load(Ordering::Relaxed);
        println!("allocations: one caller x 64 on their way, {keys} keys");
        println!(
            "  {} allocations for {} commands: {:.2} per command",
            allocations,
            report.ops,
            allocations as f64 / report.ops.max(1) as f64
        );
    }
    if what == "network" || what == "all" {
        let clients = args.num("clients", 16);
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, "127.0.0.1:0".parse().expect("address"))
            .configure(|c| c.edges = args.num("edges", 1))
            .start()
            .expect("the server did not start");
        let addr = server.addr(Protocol::Native).expect("a native listener");
        let _ = network(addr, 1, keys, Duration::from_millis(300));
        println!("{}", network(addr, 1, keys, duration));
        println!("{}", network(addr, clients, keys, duration));
        server.shutdown();
    }
    drop(handle);
    runtime.shutdown();
}
