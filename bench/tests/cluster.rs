//! The cluster run starts a group of three nodes on the loopback interface
//! and counts every command it sends, and each it was told of is carried
//! out once. The benchmark runs it at tiny sizes too.

use std::process::Command;
use std::time::{Duration, Instant};

use zero_rs_bench::{Load, LocalGroup, group_loop};
use zr_runtime::Outcome;
use zr_testkit::ledger::{Answer, Query};

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(30);

#[test]
fn every_command_the_group_accepted_was_carried_out_once() {
    const KEYS: u64 = 7;
    let group = LocalGroup::start(2, &[]).expect("the group did not start");
    let primaries = group.wait_ready(PATIENCE).expect("the group became ready");
    assert_eq!(primaries.len(), 2);
    let (mut accepted, mut unknown) = (0, 0);
    for (threads, depth) in [(1, 1), (2, 8), (3, 64)] {
        let run = format!("{threads} x {depth}");
        let load = Load::deposits(KEYS);
        let report = group_loop(&group, threads, depth, &load, Duration::from_millis(200));
        assert!(report.ops > report.failed, "{run}: {report}");
        // A command refused because its primary stepped down may or may not
        // have been carried out; nothing else is refused.
        for (why, n) in &report.refused {
            assert_eq!(why, "NotLeader", "{run}: {report}");
            unknown += n;
        }
        accepted += report.ops - report.failed;
    }
    // Each command is a deposit of 1, and only a primary answers a query.
    let deadline = Instant::now() + PATIENCE;
    let balances: u64 = (0..KEYS)
        .map(|account| {
            loop {
                assert!(
                    Instant::now() < deadline,
                    "no primary answered for k{account}"
                );
                let answered = group.handles().iter().find_map(|handle| {
                    match handle.query(format!("k{account}"), Query::Balance).wait() {
                        Outcome::Answer {
                            answer: Answer(balance),
                            ..
                        } => Some(balance),
                        _ => None,
                    }
                });
                match answered {
                    Some(balance) => break balance,
                    None => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        })
        .sum();
    assert!(
        accepted <= balances && balances <= accepted + unknown,
        "{accepted} accepted, {unknown} unknown, {balances} carried out"
    );
    assert!(group.link_stats().sent > 0);
    group.shutdown();
}

#[test]
fn the_benchmark_runs_a_group_at_tiny_sizes_in_memory_and_on_disk() {
    let bench = env!("CARGO_BIN_EXE_zr-bench");
    let tiny = [
        "cluster",
        "--partitions",
        "2",
        "--seconds",
        "0.1",
        "--keys",
        "5",
        "--threads",
        "2",
        "--depth",
        "4",
    ];
    let output = Command::new(bench)
        .args(tiny)
        .output()
        .expect("the benchmark ran");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains("storage memory"), "{text}");
    assert!(text.contains("cluster: a group of 3"), "{text}");
    assert!(text.contains("links: "), "{text}");

    let root = std::env::temp_dir().join(format!("zr-bench-cluster-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let path = root.to_str().expect("a path in UTF-8");
    for round in ["a new group", "the same group again"] {
        let output = Command::new(bench)
            .args(tiny)
            .args(["--dir", path, "--sync", "os"])
            .output()
            .expect("the benchmark ran");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{round}: {text}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(text.contains("storage of node 2"), "{round}: {text}");
        for node in 0..3 {
            assert!(root.join(format!("node{node}")).is_dir(), "{round}");
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}
