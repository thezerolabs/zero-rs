//! Where `zr-bench` pins the threads of what it runs: the edges of the
//! server a run over the network starts, so that it can use the latency
//! profile, and the partitions of each node of `cluster`.
//!
//! The runs pin threads, which only Linux can do, so the tests run there
//! only, one at a time.

#![cfg(target_os = "linux")]

use std::process::Command;
use std::sync::{Mutex, MutexGuard};

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn one_at_a_time() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The processors this process may run on.
fn allowed() -> Vec<usize> {
    let status = std::fs::read_to_string("/proc/self/status").expect("the process's status");
    let list = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .expect("the processors it may run on");
    let mut cores = Vec::new();
    for part in list.trim().split(',').filter(|part| !part.is_empty()) {
        match part.split_once('-') {
            Some((from, to)) => cores.extend(
                from.parse::<usize>().expect("a processor")..=to.parse().expect("a processor"),
            ),
            None => cores.push(part.parse().expect("a processor")),
        }
    }
    cores
}

/// The last `count` processors this process may run on, if they follow one
/// another.
fn last_in_a_row(count: usize) -> Option<usize> {
    let allowed = allowed();
    let first = *allowed.get(allowed.len().checked_sub(count)?)?;
    if (first..first + count).all(|core| allowed.contains(&core)) && allowed.len() > count {
        Some(first)
    } else {
        println!(
            "skipped: this needs {count} processors in a row and one more; there is {allowed:?}"
        );
        None
    }
}

/// Runs the benchmark with `args` and returns what it printed, whether it
/// ended well, and what it wrote of errors.
fn bench(args: &[String]) -> (String, bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .args(args)
        .output()
        .expect("the benchmark ran");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn words(line: &str) -> Vec<String> {
    line.split_whitespace().map(str::to_string).collect()
}

#[test]
fn a_run_over_the_network_in_the_latency_profile_pins_its_edges_off_the_partitions() {
    let _one = one_at_a_time();
    let Some(edge) = last_in_a_row(3) else {
        return;
    };
    let partitions = edge + 1;
    let (text, ok, errors) = bench(&words(&format!(
        "network --seconds 0.2 --partitions 2 --clients 2 --profile latency --pin-from \
         {partitions} --edge-pin-from {edge}"
    )));
    assert!(ok, "{text}\n{errors}");
    for line in [
        format!("profile Latency, partitions pinned from processor {partitions}"),
        format!(
            "edges pinned from processor {edge}; the runtime's threads that are not pinned keep \
             off {edge}"
        ),
    ] {
        assert!(text.lines().any(|seen| seen == line), "{line}:\n{text}");
    }
    let runs = text
        .lines()
        .filter(|line| line.starts_with("network: "))
        .count();
    assert_eq!(runs, 2, "{text}");
    // Neither the partitions' processors nor the edge's were given up.
    for setting in ["pin_from", "keep_off"] {
        assert!(
            !text.contains(&format!("refused {setting}")),
            "{setting}:\n{text}"
        );
    }
}

#[test]
fn a_run_over_the_network_in_the_latency_profile_without_its_edges_pinned_is_refused_at_once() {
    let _one = one_at_a_time();
    let Some(first) = last_in_a_row(2) else {
        return;
    };
    let (text, ok, errors) = bench(&words(&format!(
        "network --seconds 0.2 --partitions 2 --profile latency --pin-from {first}"
    )));
    assert!(!ok, "{text}\n{errors}");
    assert!(errors.contains("--edge-pin-from N"), "{text}\n{errors}");
    // Refused before the runtime was started.
    assert!(!text.contains("zero-rs "), "{text}\n{errors}");
}

#[test]
fn a_run_that_starts_no_server_neither_pins_nor_keeps_off_edges() {
    let _one = one_at_a_time();
    let Some(edge) = last_in_a_row(2) else {
        return;
    };
    let partition = edge + 1;
    let (text, ok, errors) = bench(&words(&format!(
        "closed --seconds 0.1 --partitions 1 --pin-from {partition} --edge-pin-from {edge}"
    )));
    assert!(ok, "{text}\n{errors}");
    let line = format!("profile Frugal, partitions pinned from processor {partition}");
    assert!(text.lines().any(|seen| seen == line), "{line}:\n{text}");
    assert!(!text.contains("edges pinned"), "{text}");
}

#[test]
fn each_node_of_a_group_has_its_partitions_pinned_after_the_one_before() {
    let _one = one_at_a_time();
    let Some(first) = last_in_a_row(3) else {
        return;
    };
    let (text, ok, errors) = bench(&words(&format!(
        "cluster --seconds 0.1 --partitions 1 --keys 5 --threads 1 --depth 2 --pin-from {first}"
    )));
    assert!(ok, "{text}\n{errors}");
    let line =
        format!("profile Frugal, the partitions of node n pinned from processor {first} + 1n");
    assert!(text.lines().any(|seen| seen == line), "{line}:\n{text}");
    assert!(!text.contains("refused pin_from"), "{text}");
    assert!(text.contains("links: "), "{text}");
}
