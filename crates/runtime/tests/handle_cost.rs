//! What a call through the embedding program's handle costs: closed loops
//! of commands from one thread and from eight to one partition, with no
//! edge port made and with one, so that the share the embedding program is
//! held to once a port is made is on the path. Each line it prints starts
//! with `MEASURE`; a release build gives the figures that count, and
//! `ZR_MEASURE_MS` sets how long each loop runs (300 ms unless set).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use zero_rs_runtime::{Call, Handle, Outcome, Runtime};
use zr_testkit::ledger::{Command, Ledger};

/// How long each loop runs.
fn each() -> Duration {
    let ms = std::env::var("ZR_MEASURE_MS")
        .ok()
        .and_then(|ms| ms.parse().ok())
        .unwrap_or(300);
    Duration::from_millis(ms)
}

/// Sends commands from `threads` threads through `handle` for `took`, each
/// thread keeping `depth` of them on their way to keys of its own, and
/// returns how many were answered. Every one must be accepted.
fn closed_loop(handle: &Handle<Ledger>, threads: usize, depth: usize, took: Duration) -> u64 {
    let until = Instant::now() + took;
    std::thread::scope(|scope| {
        let callers: Vec<_> = (0..threads)
            .map(|thread| {
                let handle = handle.clone();
                scope.spawn(move || {
                    let keys: Vec<String> = (0..depth).map(|n| format!("t{thread}-k{n}")).collect();
                    let mut on_their_way: VecDeque<Call<Outcome<Ledger>>> = VecDeque::new();
                    let mut answered = 0u64;
                    let mut next = 0;
                    while Instant::now() < until {
                        while on_their_way.len() < depth {
                            on_their_way.push_back(
                                handle.command(keys[next].as_str(), Command::Deposit(1)),
                            );
                            next = (next + 1) % depth;
                        }
                        if let Some(call) = on_their_way.pop_front() {
                            accepted(call.wait());
                            answered += 1;
                        }
                    }
                    for call in on_their_way {
                        accepted(call.wait());
                        answered += 1;
                    }
                    answered
                })
            })
            .collect();
        callers
            .into_iter()
            .map(|caller| caller.join().expect("a caller panicked"))
            .sum()
    })
}

fn accepted(outcome: Outcome<Ledger>) {
    assert!(
        matches!(outcome, Outcome::Accepted { .. }),
        "a command was answered {outcome:?}"
    );
}

#[test]
fn what_a_call_through_the_handle_costs_from_one_thread_and_from_eight() {
    let took = each();
    for port in [false, true] {
        let runtime = Runtime::builder(Ledger)
            .partitions(1)
            .memory()
            .start()
            .unwrap();
        let handle = runtime.handle();
        let edge = port.then(|| runtime.edge(|| {}).unwrap());
        // Warm up: threads, caches and the first allocations.
        closed_loop(&handle, 8, 64, Duration::from_millis(100));
        for (threads, depth) in [(1, 1), (1, 64), (8, 1), (8, 64)] {
            let started = Instant::now();
            let calls = closed_loop(&handle, threads, depth, took);
            let elapsed = started.elapsed();
            println!(
                "MEASURE handle, 1 partition, {}, {threads} threads x {depth} on their way: {} calls a second, {} ns a call",
                if port {
                    "an edge port made"
                } else {
                    "no edge port"
                },
                (calls as f64 / elapsed.as_secs_f64()) as u64,
                elapsed.as_nanos() / u128::from(calls.max(1))
            );
        }
        drop(edge);
        runtime.shutdown();
    }
}
