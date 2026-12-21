//! The network run counts every command it sends, and each is carried out
//! once, however many are on their way and however they are framed — over plain
//! TCP, over TLS, and on partition-attached affine connections.

use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use zero_rs_bench::{
    Load, NetworkRun, NetworkTarget, ROUTING_SEED, Report, localhost_tls, network, network_affine,
    network_affine_tls, network_measured, network_tls,
};
use zr_runtime::{DirStorage, Handle, Outcome, PathCounts, Runtime};
use zr_server::{Protocol, ResidentStats, Server};
use zr_testkit::Ledger;
use zr_testkit::ledger::{Answer, Query};

fn sum_balances(handle: &Handle<Ledger>, keys: u64) -> u64 {
    (0..keys)
        .map(
            |account| match handle.query(format!("k{account}"), Query::Balance).wait() {
                Outcome::Answer {
                    answer: Answer(balance),
                    ..
                } => balance,
                other => panic!("k{account}: {other:?}"),
            },
        )
        .sum()
}

fn sum_path_counts(handle: &Handle<Ledger>, partitions: u32) -> PathCounts {
    let mut sum = PathCounts::default();
    for p in 0..partitions {
        let c = handle.path_counts(p);
        sum.request_handoffs += c.request_handoffs;
        sum.answer_handoffs += c.answer_handoffs;
        sum.partition_wakeups += c.partition_wakeups;
        sum.edge_wakeups += c.edge_wakeups;
    }
    sum
}

fn diff_path_counts(after: PathCounts, before: PathCounts) -> PathCounts {
    PathCounts {
        request_handoffs: after
            .request_handoffs
            .saturating_sub(before.request_handoffs),
        answer_handoffs: after.answer_handoffs.saturating_sub(before.answer_handoffs),
        partition_wakeups: after
            .partition_wakeups
            .saturating_sub(before.partition_wakeups),
        edge_wakeups: after.edge_wakeups.saturating_sub(before.edge_wakeups),
    }
}

fn assert_zero_hops_and_active_residents(
    label: &str,
    report: &Report,
    path: (PathCounts, PathCounts),
    residents: (&[ResidentStats], &[ResidentStats]),
    expected_attached: u64,
) {
    let (path_before, path_after) = path;
    let (res_before, res_after) = residents;
    assert!(report.ops > 0, "{label}: expected >0 ops: {report}");
    assert_eq!(report.failed, 0, "{label}: unexpected failures: {report}");
    let diff = diff_path_counts(path_after, path_before);
    assert_eq!(
        diff,
        PathCounts::default(),
        "{label}: attached commands must cross 0 threads and wake 0 threads, got {diff:?}"
    );
    let attached: u64 = res_after.iter().map(|r| r.attached).sum();
    assert_eq!(
        attached, expected_attached,
        "{label}: expected {expected_attached} live attached connections, got {attached}"
    );
    let foreign: u64 = res_after
        .iter()
        .zip(res_before)
        .map(|(a, b)| a.foreign.saturating_sub(b.foreign))
        .sum();
    assert_eq!(foreign, 0, "{label}: expected 0 foreign forwards");
    let take_in_turns: u64 = res_after
        .iter()
        .zip(res_before)
        .map(|(a, b)| a.take_in_turns.saturating_sub(b.take_in_turns))
        .sum();
    let hand_out_turns: u64 = res_after
        .iter()
        .zip(res_before)
        .map(|(a, b)| a.hand_out_turns.saturating_sub(b.hand_out_turns))
        .sum();
    assert!(
        take_in_turns > 0 && hand_out_turns > 0,
        "{label}: expected active resident turns, got take_in={take_in_turns}, hand_out={hand_out_turns}"
    );
    assert!(
        res_after.iter().all(|r| !r.dead),
        "{label}: resident died: {res_after:?}"
    );
}

#[test]
fn every_command_counted_was_carried_out_once_however_it_was_sent() {
    const KEYS: u64 = 7;
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .memory()
        .start()
        .expect("the runtime did not start");
    let handle = runtime.handle();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, "127.0.0.1:0".parse().expect("address"))
        .tell_routing(0)
        .configure(|c| {
            c.edges = 2;
            c.attach_to_partitions = true;
        })
        .start()
        .expect("the server did not start");
    let addr = server.addr(Protocol::Native).expect("a native listener");
    let mut deposits = 0;
    // One at a time as before, many on their way one to a frame, batches
    // smaller than the depth, as large as it, and asked larger — both over
    // ordinary connections and over warmed partition-attached connections.
    for (depth, batch) in [(1, 0), (8, 0), (16, 4), (64, 64), (4, 9)] {
        for attached in [false, true] {
            let mode = if attached { "affine" } else { "ordinary" };
            let run = format!("{mode} depth {depth}, batch {batch}");
            let load = Load::deposits(KEYS);
            let report = if attached {
                network_affine(addr, 2, &load, Duration::from_millis(200), depth, batch)
            } else {
                network(addr, 2, &load, Duration::from_millis(200), depth, batch)
            };
            assert!(report.ops > 0, "{run}: {report}");
            assert_eq!(report.failed, 0, "{run}: {report}");
            assert!(report.refused.is_empty(), "{run}: {report}");
            // Each command is a deposit of 1.
            deposits += report.ops;
            assert_eq!(sum_balances(&handle, KEYS), deposits, "{run}");
        }
    }
    server.shutdown();
    drop(handle);
    runtime.shutdown();
}

#[test]
fn attached_network_run_crosses_zero_threads_and_wakes_none() {
    const PARTITIONS: u32 = 2;
    const CLIENTS: usize = 2;
    let runtime = Runtime::builder(Ledger)
        .partitions(PARTITIONS)
        .storage(DirStorage::memory().routing_seed(ROUTING_SEED))
        .start()
        .expect("the runtime did not start");
    let handle = runtime.handle();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, "127.0.0.1:0".parse().expect("address"))
        .tell_routing(0)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .start()
        .expect("the server did not start");
    let addr = server.addr(Protocol::Native).expect("a native listener");
    let load = Load::deposits(16);

    let (report, (pc_before, res_before), (pc_after, res_after)) = network_measured(
        NetworkTarget::Affine(addr),
        NetworkRun {
            clients: CLIENTS,
            load: &load,
            duration: Duration::from_millis(200),
            depth: 1,
            batch: 0,
            rate: None,
        },
        || {
            std::thread::yield_now();
            (
                sum_path_counts(&handle, PARTITIONS),
                server.resident_stats(),
            )
        },
        |_| {
            std::thread::yield_now();
            (
                sum_path_counts(&handle, PARTITIONS),
                server.resident_stats(),
            )
        },
    );
    assert_zero_hops_and_active_residents(
        "plain tcp affine",
        &report,
        (pc_before, pc_after),
        (&res_before, &res_after),
        (CLIENTS * PARTITIONS as usize) as u64,
    );

    // On the same server, ordinary connections cross threads twice per command.
    let (ord_report, ord_before, ord_after) = network_measured(
        NetworkTarget::Tcp(addr),
        NetworkRun {
            clients: 1,
            load: &load,
            duration: Duration::from_millis(200),
            depth: 1,
            batch: 0,
            rate: None,
        },
        || {
            std::thread::yield_now();
            sum_path_counts(&handle, PARTITIONS)
        },
        |_| {
            std::thread::yield_now();
            sum_path_counts(&handle, PARTITIONS)
        },
    );
    assert!(ord_report.ops > 0 && ord_report.failed == 0, "{ord_report}");
    let ord_diff = diff_path_counts(ord_after, ord_before);
    assert_eq!(ord_diff.request_handoffs, ord_report.ops);
    assert_eq!(ord_diff.answer_handoffs, ord_report.ops);
    assert_eq!(ord_diff.total_handoffs(), 2 * ord_report.ops);
    assert!(ord_diff.total_wakeups() <= 2 * ord_report.ops);

    server.shutdown();
    drop(handle);
    runtime.shutdown();
}

#[test]
fn network_over_tls_carries_out_every_command_both_ordinary_and_affine() {
    const PARTITIONS: u32 = 2;
    const KEYS: u64 = 12;
    let (tls, roots) = localhost_tls().expect("self-signed localhost TLS");
    let runtime = Runtime::builder(Ledger)
        .partitions(PARTITIONS)
        .storage(DirStorage::memory().routing_seed(ROUTING_SEED))
        .start()
        .expect("the runtime did not start");
    let handle = runtime.handle();
    let server = Server::builder(&runtime)
        .tls(tls)
        .listen(Protocol::Https, "127.0.0.1:0".parse().expect("address"))
        .tell_routing(0)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .start()
        .expect("the server did not start");
    let addr = server.addr(Protocol::Https).expect("an HTTPS listener");
    let load = Load::deposits(KEYS);
    let mut deposits = 0;

    let ordinary = network_tls(
        addr,
        roots.clone(),
        2,
        &load,
        Duration::from_millis(200),
        1,
        0,
    );
    assert!(ordinary.ops > 0 && ordinary.failed == 0, "{ordinary}");
    deposits += ordinary.ops;
    assert_eq!(sum_balances(&handle, KEYS), deposits);

    let affine = network_affine_tls(
        addr,
        roots.clone(),
        2,
        &load,
        Duration::from_millis(200),
        4,
        2,
    );
    assert!(affine.ops > 0 && affine.failed == 0, "{affine}");
    deposits += affine.ops;
    assert_eq!(sum_balances(&handle, KEYS), deposits);

    let (measured, (pc_before, res_before), (pc_after, res_after)) = network_measured(
        NetworkTarget::AffineTls(addr, Arc::new(roots)),
        NetworkRun {
            clients: 2,
            load: &load,
            duration: Duration::from_millis(200),
            depth: 1,
            batch: 0,
            rate: None,
        },
        || {
            std::thread::yield_now();
            (
                sum_path_counts(&handle, PARTITIONS),
                server.resident_stats(),
            )
        },
        |_| {
            std::thread::yield_now();
            (
                sum_path_counts(&handle, PARTITIONS),
                server.resident_stats(),
            )
        },
    );
    assert_zero_hops_and_active_residents(
        "tls affine",
        &measured,
        (pc_before, pc_after),
        (&res_before, &res_after),
        (2 * PARTITIONS as usize) as u64,
    );
    deposits += measured.ops;
    assert_eq!(sum_balances(&handle, KEYS), deposits);

    server.shutdown();
    drop(handle);
    runtime.shutdown();
}

fn run_bench(args: &[&str]) -> (String, bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .args(args)
        .output()
        .expect("zr-bench ran");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn zr_bench_network_reports_affine_spin_tls_and_idle_figures() {
    let (text, ok, errors) = run_bench(&[
        "network",
        "--affine",
        "on",
        "--spin",
        "0",
        "--partitions",
        "2",
        "--seconds",
        "0.1",
        "--clients",
        "2",
        "--keys",
        "8",
        "--idle-seconds",
        "0.1",
    ]);
    assert!(ok, "{text}\n{errors}");
    for expected in [
        "spin 0 (note: spin 0 runs as 1 on a partition thread without a resident)",
        "network mode: affine",
        "network (affine): 1 native clients, one command each on its way, 8 keys",
        "network (affine): 2 native clients, one command each on its way, 8 keys",
        "  path counts: 0 hand-offs (0 req, 0 ans; 0.000/cmd), 0 wake-ups (0 partition, 0 edge; 0.000/cmd)",
        "  partition sleeps: ",
        " in poller, ",
        "  resident: ",
        "0 foreign (0.000%)",
        "network idle: 2 silent connections held for ",
        "  partition sleeps (idle): ",
        "  resident (idle): ",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }
    #[cfg(target_os = "linux")]
    {
        assert!(text.contains("  server thread cpu: "), "{text}");
        assert!(text.contains("  server thread cpu (idle): "), "{text}");
    }

    // Ordinary mode with --spin 0 prints the spin-0 note beside partition sleeps.
    let (ord_text, ord_ok, ord_err) = run_bench(&[
        "network",
        "--affine",
        "off",
        "--spin",
        "0",
        "--partitions",
        "2",
        "--seconds",
        "0.1",
        "--clients",
        "2",
        "--keys",
        "8",
    ]);
    assert!(ord_ok, "{ord_text}\n{ord_err}");
    assert!(
        ord_text.contains("; note: spin 0 runs as 1 without a resident"),
        "{ord_text}"
    );
    assert!(ord_text.contains("  path counts: "), "{ord_text}");
    assert!(!ord_text.contains("  resident: "), "{ord_text}");

    // TLS + affine mode via CLI.
    let (tls_text, tls_ok, tls_err) = run_bench(&[
        "network",
        "--affine",
        "on",
        "--tls",
        "on",
        "--partitions",
        "2",
        "--seconds",
        "0.1",
        "--clients",
        "2",
        "--keys",
        "8",
    ]);
    assert!(tls_ok, "{tls_text}\n{tls_err}");
    for expected in [
        "network transport: TLS",
        "network (affine, tls): 1 native clients",
        "network (affine, tls): 2 native clients",
        "  path counts: 0 hand-offs (0 req, 0 ans; 0.000/cmd), 0 wake-ups (0 partition, 0 edge; 0.000/cmd)",
    ] {
        assert!(
            tls_text.contains(expected),
            "missing {expected:?} in:\n{tls_text}"
        );
    }

    // Refused flag combinations with --link shm.
    let (shm_aff_out, shm_aff_ok, shm_aff_err) = run_bench(&[
        "network",
        "--affine",
        "on",
        "--link",
        "shm",
        "--seconds",
        "0.1",
    ]);
    assert!(!shm_aff_ok, "{shm_aff_out}\n{shm_aff_err}");
    assert!(
        shm_aff_err.contains("--affine on is not supported with --link shm"),
        "{shm_aff_err}"
    );

    let (shm_tls_out, shm_tls_ok, shm_tls_err) = run_bench(&[
        "network",
        "--tls",
        "on",
        "--link",
        "shm",
        "--seconds",
        "0.1",
    ]);
    assert!(!shm_tls_ok, "{shm_tls_out}\n{shm_tls_err}");
    assert!(
        shm_tls_err.contains("--tls on is not supported with --link shm"),
        "{shm_tls_err}"
    );
}
