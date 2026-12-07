//! The cluster run starts a group of three nodes on the loopback interface
//! and counts every command it sends, and each it was told of is carried
//! out once. The benchmark runs it at tiny sizes too.

use std::process::Command;
use std::time::{Duration, Instant};

use zero_rs_bench::{Load, LocalGroup, Wire, group_loop};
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

/// The options of a tiny run of `cluster`.
const TINY: [&str; 11] = [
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

/// Runs `zr-bench` with `args` and returns what it printed, whether it
/// ended well, and what it wrote of errors.
fn bench(args: &[&str]) -> (String, bool, String) {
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

/// A directory of this test's own, which is not there yet.
fn fresh_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("zr-bench-cluster-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn the_head_of_a_group_run_names_only_the_storage_its_replicas_honour() {
    let dir = fresh_dir("head");
    let path = dir.to_str().expect("a path in UTF-8");
    let (text, ok, errors) = bench(&[&TINY[..], &["--dir", path, "--sync", "os"][..]].concat());
    assert!(ok, "{text}\n{errors}");
    let head = text
        .lines()
        .find(|line| line.contains(": a group of 3 on the loopback interface, 2 partitions"))
        .unwrap_or_else(|| panic!("no head line in {text}"));
    assert!(head.contains("sync Os"), "{head}");
    // The replicas' logs make plain writes and syncs only, which none of
    // these change.
    for unused in ["io_uring", " ring ", "direct I/O", "shared full flushes"] {
        assert!(!head.contains(unused), "{unused:?} in {head}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_group_run_is_refused_the_options_of_writes_its_replicas_do_not_make() {
    let dir = fresh_dir("refused");
    let path = dir.to_str().expect("a path in UTF-8");
    let options = [
        ["--uring", "off"],
        ["--ring", "plain"],
        ["--direct-io", "on"],
        ["--shared-flush", "on"],
    ];
    // Every option is tried, and those taken are named together.
    let taken: Vec<String> = options
        .iter()
        .filter_map(|option| {
            let args = [&TINY[..], &["--dir", path][..], &option[..]].concat();
            let (text, ok, errors) = bench(&args);
            let refused =
                !ok && errors.contains(&format!("{}: ", option[0])) && errors.contains("cluster");
            (!refused).then(|| format!("{option:?}: {errors}{text}"))
        })
        .collect();
    assert!(taken.is_empty(), "{taken:#?}");
    // Nothing was started, so nothing was written.
    assert!(!dir.exists());
}

#[test]
fn a_group_run_over_tls_links_says_so_and_a_plain_one_says_its_links_are_plain_tcp() {
    for (option, links) in [("on", "links over TLS"), ("off", "links over plain TCP")] {
        let (text, ok, errors) = bench(&[&TINY[..], &["--tls", option][..]].concat());
        assert!(ok, "--tls {option}: {text}\n{errors}");
        let head = text
            .lines()
            .find(|line| line.contains(": a group of 3 on the loopback interface, 2 partitions"))
            .unwrap_or_else(|| panic!("no head line in {text}"));
        assert!(head.contains(links), "--tls {option}: {head}");
        // Commands went over the links, which made their connections.
        let summary = text
            .lines()
            .find(|line| line.starts_with("links: "))
            .unwrap_or_else(|| panic!("no links line in {text}"));
        assert!(!summary.starts_with("links: 0 messages"), "{summary}");
        assert!(!summary.contains(" 0 connections made"), "{summary}");
    }
    // Without the option, the links are plain.
    let (text, ok, errors) = bench(&TINY);
    assert!(ok, "{text}\n{errors}");
    assert!(text.contains("links over plain TCP"), "{text}");
}

#[test]
fn every_command_the_tls_group_accepted_was_carried_out_once() {
    const KEYS: u64 = 7;
    let group =
        LocalGroup::start_over(Wire::Tls, 2, &[], |_, _| {}).expect("the TLS group did not start");
    assert_eq!(group.wire(), Wire::Tls);
    let primaries = group.wait_ready(PATIENCE).expect("the group became ready");
    assert_eq!(primaries.len(), 2);
    let (mut accepted, mut unknown) = (0, 0);
    for (threads, depth) in [(1, 1), (2, 8)] {
        let run = format!("tls {threads} x {depth}");
        let load = Load::deposits(KEYS);
        let report = group_loop(&group, threads, depth, &load, Duration::from_millis(200));
        assert!(report.ops > report.failed, "{run}: {report}");
        for (why, n) in &report.refused {
            assert_eq!(why, "NotLeader", "{run}: {report}");
            unknown += n;
        }
        accepted += report.ops - report.failed;
    }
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
    let stats = group.link_stats();
    assert!(stats.sent > 0 && stats.connects > 0, "{stats:?}");
    group.shutdown();
}
