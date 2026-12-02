//! The cluster run says what its replicas' own work cost: for each loop,
//! what an appended batch took of its replica's disk and how long each step
//! of an append took, on lines added after those it printed before.

use std::process::Command;
use std::time::Duration;

use zero_rs_bench::{Load, LocalGroup, group_loop};

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(30);

/// The steps of an append on a store that keeps a file for each batch, in
/// the order it makes them: the file, its body and the sync of it, the
/// record that says the body is durable and the sync of it, and the sync
/// of the directory for the file's name.
const STEPS: [&str; 7] = [
    "an append, start to end",
    "1st creation",
    "1st write",
    "1st file sync",
    "2nd write",
    "2nd file sync",
    "1st directory sync",
];

/// Checks the lines of one loop, the first of `lines`: what a batch took,
/// then a timed line for an append and for each of its steps in order.
/// Returns how many lines it read.
fn check_loop(lines: &[String], name: &str) -> usize {
    let text = lines.join("\n");
    let head = format!("replicas' disk work in {name}");
    assert!(lines[0].starts_with(&head), "{head}: {text}");
    for figure in [
        " batches appended on the 3 nodes; for each, ",
        " durable writes, ",
        " file syncs, ",
        " directory syncs, ",
        " creations (",
        " waits for the device",
    ] {
        assert!(lines[0].contains(figure), "{figure}: {text}");
    }
    let mut at = 1;
    for step in STEPS {
        let line = lines[at].trim_start();
        let timed = format!("{step} µs: mean ");
        assert!(line.starts_with(&timed), "{timed}: {text}");
        assert!(line.contains("  p50 ") && line.contains("  p99 "), "{text}");
        let samples = line.rsplit(' ').next().and_then(|n| n.parse::<u64>().ok());
        assert!(samples.is_some_and(|n| n > 0), "{step}: {text}");
        at += 1;
    }
    assert!(
        lines[at]
            .trim_start()
            .starts_with("outside those calls µs: "),
        "{text}"
    );
    at += 1;
    assert!(
        lines[at].trim_start().starts_with("other disk operations "),
        "{text}"
    );
    at + 1
}

#[test]
fn each_loop_against_a_group_adds_the_lines_of_its_replicas_disk_work() {
    let group = LocalGroup::start(1, &[]).expect("the group did not start");
    group.wait_ready(PATIENCE).expect("the group became ready");
    assert!(group.breakdown().is_empty(), "no loop has run yet");

    let load = Load::deposits(3);
    let report = group_loop(&group, 1, 1, &load, Duration::from_millis(200));
    assert!(report.ops > report.failed, "{report}");
    let one = group.breakdown();
    let read = check_loop(&one, "loop 1 (1 threads x 1 on their way, ");
    // In memory there is no journal to count, so that is all.
    assert_eq!(read, one.len(), "{}", one.join("\n"));

    // A second loop adds its lines, and leaves those of the first.
    let report = group_loop(&group, 2, 4, &load, Duration::from_millis(100));
    assert!(report.ops > report.failed, "{report}");
    let two = group.breakdown();
    assert_eq!(two[..read], one[..]);
    let more = check_loop(&two[read..], "loop 2 (2 threads x 4 on their way, ");
    assert_eq!(read + more, two.len(), "{}", two.join("\n"));
    group.shutdown();
}

/// Checks what the benchmark printed: every line it printed before is
/// there, and after the last of them come the lines of each loop.
fn check_printed(text: &str, run: &str) {
    let reports = text
        .lines()
        .filter(|line| line.starts_with("cluster: a group of 3"))
        .count();
    assert!(reports >= 2, "{run}: {text}");
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    let links = lines
        .iter()
        .position(|line| line.starts_with("links: "))
        .unwrap_or_else(|| panic!("{run}: {text}"));
    let first = lines
        .iter()
        .position(|line| line.starts_with("replicas' disk work in "))
        .unwrap_or_else(|| panic!("{run}: {text}"));
    assert!(links < first, "{run}: {text}");
    // The loop that warms the group up has its lines too.
    let mut at = first;
    let mut loops = 0;
    while at < lines.len() && lines[at].starts_with("replicas' disk work in ") {
        loops += 1;
        at += check_loop(&lines[at..], &format!("loop {loops} ("));
        // On a disk whose journal the system shows, its commits follow.
        if at < lines.len() && lines[at].trim_start().starts_with("the journals under ") {
            at += 1;
        }
    }
    assert!(loops > reports, "{run}: {text}");
    assert_eq!(at, lines.len(), "{run}: {text}");
}

#[test]
fn the_benchmark_prints_the_disk_work_of_each_loop_after_the_lines_it_printed_before() {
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
    check_printed(&text, "in memory");

    let root = std::env::temp_dir().join(format!("zr-bench-cluster-work-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let path = root.to_str().expect("a path in UTF-8");
    let output = Command::new(bench)
        .args(tiny)
        .args(["--dir", path, "--sync", "os"])
        .output()
        .expect("the benchmark ran");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    check_printed(&text, "on disk");
    let _ = std::fs::remove_dir_all(&root);
}
