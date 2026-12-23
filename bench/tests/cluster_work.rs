//! The cluster run says what its replicas' own work cost: for each loop,
//! what an appended batch took of its replica's disk and how long each step
//! of an append took, then what the replicas' threads handed each other
//! for each round and the wake-ups that took, on lines added after those
//! it printed before.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use zero_rs_bench::{Load, LocalGroup, group_loop};

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(30);

/// The steps of an append on a store that keeps a file for each batch, in
/// the order it makes them: the part file, its record sector, its body, the
/// sync of both before renaming to the final frame file, and the sync of the
/// directory for the file's name.
const STEPS: [&str; 6] = [
    "an append, start to end",
    "1st creation",
    "1st write",
    "2nd write",
    "1st file sync",
    "1st directory sync",
];

/// Checks the lines of one loop, the first of `lines`: what a batch took,
/// then a timed line for an append and for each of its steps in order, the
/// other operations, and how often a directory was listed. Returns how
/// many lines it read.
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
    at += 1;
    // How often a directory was listed, by the stores and by the readers
    // of their logs: two counts, whatever they are.
    let listed = lines[at].trim_start();
    let counts = listed
        .strip_prefix("directory listings: ")
        .and_then(|rest| rest.strip_suffix(" by readers of the log"))
        .and_then(|rest| rest.split_once(" by the stores' own operations, "));
    assert!(
        counts.is_some_and(|(stores, readers)| {
            stores.parse::<u64>().is_ok() && readers.parse::<u64>().is_ok()
        }),
        "{text}"
    );
    at + 1
}

/// The times of the hand-offs, in the order they are printed, and whether
/// each must have been taken at least once in a loop that committed
/// anything: every operation waits for its disk thread and every report
/// for its partition's thread, however briefly, but a loop may find no
/// thread waiting or asleep.
const HOPS: [(&str, bool); 4] = [
    ("an operation waiting for its disk thread", true),
    ("those that found the thread waiting", false),
    ("a report waiting for its partition thread", true),
    ("a partition thread found asleep, until it ran again", false),
];

/// Checks the lines of one loop's hand-offs, the first of `lines`: what
/// the replicas' threads handed each other for each round, the wake-ups
/// that took, and how long the hand-offs that are timed waited. Returns
/// how many lines it read.
fn check_handed(lines: &[String], name: &str) -> usize {
    let text = lines.join("\n");
    let head = format!("replicas' hand-offs in {name}");
    assert!(lines[0].starts_with(&head), "{head}: {text}");
    for figure in [
        " rounds committed (moves of a primary's commit point); for each, on the 3 nodes together, ",
        " messages handed to sender threads, ",
        " delivered by reader threads, ",
        " operations given to disk threads, ",
        " reports handed back by them",
    ] {
        assert!(lines[0].contains(figure), "{figure}: {text}");
    }
    // The loop committed something: the figures are for each of its rounds.
    let rounds = lines[0]
        .split(": ")
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .and_then(|n| n.parse::<u64>().ok());
    assert!(rounds.is_some_and(|n| n > 0), "{text}");
    let woken = lines[1].trim_start();
    assert!(
        woken.starts_with("wake-ups of partition threads for each round: "),
        "{text}"
    );
    for figure in [
        " by reader threads, ",
        " by disk threads, ",
        " of them found the thread asleep; ",
        " of them found it asleep; ",
        " the threads went to sleep ",
    ] {
        assert!(woken.contains(figure), "{figure}: {text}");
    }
    let woken = lines[2].trim_start();
    assert!(
        woken.starts_with("wake-ups of disk threads for each round: "),
        "{text}"
    );
    assert!(
        woken.ends_with(" of them found the thread waiting"),
        "{text}"
    );
    let mut at = 3;
    // Messages that were lost are told of only when there were any.
    if lines[at]
        .trim_start()
        .starts_with("messages lost on the way: ")
    {
        at += 1;
    }
    for (hop, always) in HOPS {
        let line = lines[at].trim_start();
        let timed = format!("{hop} µs: mean ");
        assert!(line.starts_with(&timed), "{timed}: {text}");
        assert!(line.contains("  p50 ") && line.contains("  p99 "), "{text}");
        let samples = line.rsplit(' ').next().and_then(|n| n.parse::<u64>().ok());
        assert!(samples.is_some_and(|n| n > 0 || !always), "{hop}: {text}");
        at += 1;
    }
    at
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
    let name = "loop 1 (1 threads x 1 on their way, ";
    let disk = check_loop(&one, name);
    // In memory there is no journal to count, so the hand-offs follow, and
    // that is all.
    let mut read = disk + check_handed(&one[disk..], name);
    if read < one.len()
        && one[read]
            .trim_start()
            .starts_with(&format!("cpu in {name}"))
    {
        read += 1;
    }
    assert_eq!(read, one.len(), "{}", one.join("\n"));

    // A second loop adds its lines, and leaves those of the first.
    let report = group_loop(&group, 2, 4, &load, Duration::from_millis(100));
    assert!(report.ops > report.failed, "{report}");
    let two = group.breakdown();
    assert_eq!(two[..read], one[..]);
    let name = "loop 2 (2 threads x 4 on their way, ";
    let disk = check_loop(&two[read..], name);
    let mut more = disk + check_handed(&two[read + disk..], name);
    if read + more < two.len()
        && two[read + more]
            .trim_start()
            .starts_with(&format!("cpu in {name}"))
    {
        more += 1;
    }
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
        let name = format!("loop {loops} (");
        at += check_loop(&lines[at..], &name);
        // On a disk whose journal the system shows, its commits follow.
        if at < lines.len() && lines[at].trim_start().starts_with("the journals under ") {
            at += 1;
        }
        // Then what the replicas' threads handed each other in that loop.
        at += check_handed(&lines[at..], &name);
        if at < lines.len()
            && lines[at]
                .trim_start()
                .starts_with(&format!("cpu in {name}"))
        {
            at += 1;
        }
    }
    assert!(loops > reports, "{run}: {text}");
    assert_eq!(at, lines.len(), "{run}: {text}");
}

/// The reasons a command fails while the group chooses a primary: the node
/// it went to is not the primary, or is the new one still taking over.
const CHOOSING: [&str; 2] = ["NotLeader ", "Overloaded "];

/// Runs the benchmark with `args` until it makes a run in which no loop
/// it reports had a command refused while the group chose a primary, for
/// `PATIENCE` at the most, and returns what that run printed. Each loop of
/// a run is checked for having committed, which holds while the group
/// keeps its primaries; a slow machine need not let it, as a backup that
/// hears nothing from its primary for an election timeout starts choosing
/// another, and the loop's commands are then refused. The reports say so,
/// apart from the lines checked.
fn steady_run(bench: &str, args: &[&str], dir: Option<&Path>) -> String {
    let deadline = Instant::now() + PATIENCE;
    let mut refused = Vec::new();
    loop {
        if let Some(dir) = dir {
            let _ = std::fs::remove_dir_all(dir);
        }
        let output = Command::new(bench)
            .args(args)
            .output()
            .expect("the benchmark ran");
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            output.status.success(),
            "{text}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let choosing: Vec<&str> = text
            .lines()
            .filter(|line| {
                line.contains(" commands in ") && CHOOSING.iter().any(|why| line.contains(why))
            })
            .collect();
        if choosing.is_empty() {
            return text;
        }
        refused.push(choosing.join(" / "));
        assert!(
            Instant::now() < deadline,
            "the group chose a primary during each of {} runs: {refused:#?}\nthe last: {text}",
            refused.len()
        );
    }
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
    let text = steady_run(bench, &tiny, None);
    check_printed(&text, "in memory");

    let root = std::env::temp_dir().join(format!("zr-bench-cluster-work-{}", std::process::id()));
    let path = root.to_str().expect("a path in UTF-8");
    let on_disk: Vec<&str> = tiny
        .iter()
        .copied()
        .chain(["--dir", path, "--sync", "os"])
        .collect();
    let text = steady_run(bench, &on_disk, Some(root.as_path()));
    check_printed(&text, "on disk");
    let _ = std::fs::remove_dir_all(&root);
}
