//! `zr-bench view` at the smallest sizes: each store it takes by name, keys
//! in order and at random, a log made as it is read and a log on disk, a
//! log on disk taken up again from a position, and the lines it refuses.
//! Only counts and names are checked here, never a rate: the figures of a
//! run this small, on a machine that builds other things, say nothing.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The fields of the line a run ends with, in the order it prints them.
const FIELDS: [&str; 38] = [
    "store",
    "order",
    "log",
    "sync",
    "direct_io",
    "records",
    "from",
    "keys",
    "view_entries",
    "entry_bytes",
    "record_bytes",
    "log_bytes",
    "log_disk_bytes",
    "log_made",
    "take_in_s",
    "take_in_per_s",
    "last_tenth_per_s",
    "steps",
    "step_p50_us",
    "step_p99_us",
    "step_max_us",
    "commits",
    "commit_p50_us",
    "commit_p99_us",
    "commit_max_us",
    "commit_total_s",
    "lookups",
    "get_p50_ns",
    "get_p99_ns",
    "miss_p50_ns",
    "miss_p99_ns",
    "clock_ns",
    "scanned",
    "scan_s",
    "scan_per_s",
    "open_s",
    "rss_bytes_per_entry",
    "source_per_s",
];

/// Runs `zr-bench view` with `args` and returns what it printed, whether it
/// ended well, and what it wrote of errors.
fn run(args: &[&str]) -> (String, bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .arg("view")
        .args(args)
        .output()
        .expect("the benchmark ran");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Runs a line that must end well and returns the fields of its last line,
/// after checking that they are the fields the load prints, in its order.
fn fields(args: &[&str]) -> HashMap<String, String> {
    let (text, ok, errors) = run(args);
    assert!(ok, "{args:?}: {text}\n{errors}");
    let lines: Vec<&str> = text.lines().filter(|l| l.starts_with("view ")).collect();
    assert_eq!(lines.len(), 1, "{text}");
    let pairs: Vec<(String, String)> = lines[0]
        .split(' ')
        .skip(1)
        .map(|field| {
            let (name, value) = field
                .split_once('=')
                .unwrap_or_else(|| panic!("{field:?} is not name=value in {:?}", lines[0]));
            assert!(!value.is_empty(), "{field:?} in {:?}", lines[0]);
            (name.to_string(), value.to_string())
        })
        .collect();
    let names: Vec<&str> = pairs.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, FIELDS, "{}", lines[0]);
    pairs.into_iter().collect()
}

fn number(fields: &HashMap<String, String>, name: &str) -> f64 {
    let value = &fields[name];
    value
        .parse()
        .unwrap_or_else(|_| panic!("{name}={value} is not a number"))
}

fn count(fields: &HashMap<String, String>, name: &str) -> u64 {
    let value = &fields[name];
    value
        .parse()
        .unwrap_or_else(|_| panic!("{name}={value} is not a count"))
}

/// A folder of its own for one test, empty at the start.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("zr-bench-view-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn path(dir: &Path) -> &str {
    dir.to_str().expect("a path the test can name")
}

/// What every run must show however it was asked: each record fed, each
/// step one commit, every lookup of a key it holds found and of a key it
/// lacks not, and a scan of what was asked.
fn check_counts(f: &HashMap<String, String>, records: u64, from: u64, view_entries: u64) {
    assert_eq!(count(f, "records"), records);
    assert_eq!(count(f, "from"), from);
    assert_eq!(count(f, "view_entries"), view_entries);
    assert_eq!(count(f, "entry_bytes"), 8 + 32 + 200);
    // The follower reads up to 1,024 records a step and commits once a
    // step.
    let fed = records - from;
    assert_eq!(count(f, "steps"), fed.div_ceil(1024));
    assert_eq!(count(f, "commits"), count(f, "steps"));
    assert!(number(f, "take_in_per_s") > 0.0);
    assert!(number(f, "last_tenth_per_s") > 0.0);
    assert!(number(f, "step_max_us") >= number(f, "step_p50_us"));
    assert!(number(f, "commit_max_us") >= number(f, "commit_p50_us"));
    // Every commit is made inside a step, so the time in commits is a part
    // of take-in.
    assert!(number(f, "commit_total_s") > 0.0);
    assert!(number(f, "commit_total_s") <= number(f, "take_in_s"));
    assert!(number(f, "source_per_s") > 0.0);
    // Resident memory is read on Linux, where the system says it, and not
    // elsewhere.
    let rss = &f["rss_bytes_per_entry"];
    if cfg!(target_os = "linux") {
        assert!(rss.parse::<f64>().is_ok(), "{rss}");
    } else {
        assert_eq!(rss, "none");
    }
}

#[test]
fn a_short_run_of_the_map_view_with_random_keys_reports_every_figure() {
    let dir = scratch("map");
    let f = fields(&[
        "--store",
        "map",
        "--entries",
        "3000",
        "--lookups",
        "400",
        "--scan",
        "2000",
        "--dir",
        path(&dir),
    ]);
    assert_eq!(
        (
            f["store"].as_str(),
            f["order"].as_str(),
            f["log"].as_str(),
            f["sync"].as_str(),
            f["direct_io"].as_str(),
            f["log_made"].as_str(),
        ),
        ("map", "random", "memory", "full", "off", "made")
    );
    check_counts(&f, 3000, 0, 3000);
    assert_eq!(count(&f, "keys"), 3000);
    assert_eq!(count(&f, "record_bytes"), 300);
    assert_eq!(count(&f, "log_bytes"), 3000 * 300);
    assert_eq!(f["log_disk_bytes"], "none");
    assert_eq!(count(&f, "lookups"), 400);
    assert_eq!(count(&f, "scanned"), 2000);
    // The map view keeps files, so it has an open to time.
    assert!(number(&f, "open_s") >= 0.0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_view_kept_in_memory_takes_keys_in_order_and_has_no_open() {
    let f = fields(&[
        "--store",
        "mem",
        "--order",
        "ordered",
        "--entries",
        "2500",
        "--lookups",
        "100",
    ]);
    assert_eq!(
        (f["store"].as_str(), f["order"].as_str()),
        ("mem", "ordered")
    );
    check_counts(&f, 2500, 0, 2500);
    // A scan of a million asked for, of a view that holds fewer, visits
    // them all.
    assert_eq!(count(&f, "scanned"), 2500);
    assert_eq!(f["open_s"], "none");
    assert_eq!(f["sync"], "none");
}

#[test]
fn fewer_keys_than_records_leave_one_entry_for_each_key() {
    let f = fields(&[
        "--store",
        "mem",
        "--entries",
        "5000",
        "--keys",
        "700",
        "--lookups",
        "300",
    ]);
    check_counts(&f, 5000, 0, 700);
    assert_eq!(count(&f, "keys"), 700);
    let f = fields(&[
        "--store",
        "mem",
        "--order",
        "ordered",
        "--entries",
        "5000",
        "--keys",
        "700",
    ]);
    check_counts(&f, 5000, 0, 700);
}

#[test]
fn a_log_on_disk_is_written_once_and_read_again_from_a_position() {
    let dir = scratch("disk");
    let f = fields(&[
        "--store",
        "map",
        "--log",
        "disk",
        "--entries",
        "3000",
        "--lookups",
        "200",
        "--dir",
        path(&dir),
    ]);
    assert_eq!(
        (f["log"].as_str(), f["log_made"].as_str()),
        ("disk", "written")
    );
    check_counts(&f, 3000, 0, 3000);
    assert_eq!(count(&f, "log_bytes"), 3000 * 300);
    assert!(count(&f, "log_disk_bytes") >= 3000 * 300);

    // The view is gone, the log stays: the next run reads the same log
    // from a position, into a view that starts empty there.
    std::fs::remove_dir_all(dir.join("view")).expect("the view's folder");
    let f = fields(&[
        "--store",
        "map",
        "--log",
        "disk",
        "--entries",
        "3000",
        "--from",
        "1000",
        "--lookups",
        "200",
        "--dir",
        path(&dir),
    ]);
    assert_eq!(f["log_made"], "found");
    check_counts(&f, 3000, 1000, 2000);

    // A longer run goes on writing where the log ends.
    std::fs::remove_dir_all(dir.join("view")).expect("the view's folder");
    let f = fields(&[
        "--store",
        "mem",
        "--log",
        "disk",
        "--entries",
        "4000",
        "--from",
        "3500",
        "--dir",
        path(&dir),
    ]);
    assert_eq!(f["log_made"], "extended");
    check_counts(&f, 4000, 3500, 500);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lines_that_would_measure_something_else_are_refused() {
    let dir = scratch("refused");
    let d = path(&dir);
    let (text, ok, errors) = run(&[
        "--store",
        "map",
        "--log",
        "disk",
        "--entries",
        "1500",
        "--dir",
        d,
    ]);
    assert!(ok, "{text}\n{errors}");
    let refused: [(&[&str], &str); 8] = [
        // A log on disk written for random keys is not read for keys in
        // order.
        (
            &[
                "--store",
                "mem",
                "--log",
                "disk",
                "--order",
                "ordered",
                "--entries",
                "1500",
                "--dir",
                d,
            ],
            "was written for",
        ),
        // A view folder that holds a view already would be taken up where
        // it ended, and measure less than was asked.
        (
            &["--store", "map", "--entries", "1000", "--dir", d],
            "holds a view already",
        ),
        (&["--store", "tree", "--entries", "10"], "--store tree"),
        (&["--store", "map", "--entries", "10"], "needs --dir"),
        (&["--log", "disk", "--entries", "10"], "needs --dir"),
        (&["--entries", "10", "--from", "10"], "--from 10"),
        (&["--entries", "10", "--gib", "1"], "give one"),
        (
            &["--entries", "10", "--payload", "5"],
            "--payload: no such option",
        ),
    ];
    for (args, why) in refused {
        let (text, ok, errors) = run(args);
        assert!(!ok, "{args:?}: {text}");
        assert!(errors.contains(why), "{args:?}: {errors}");
        assert!(
            !text.lines().any(|l| l.starts_with("view ")),
            "{args:?}: {text}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_size_in_gib_gives_as_many_records_as_that_much_log_holds() {
    let f = fields(&["--store", "mem", "--gib", "0.001", "--lookups", "100"]);
    // A thousandth of a GiB is 1,073,741.824 bytes: 3,579 records of 300.
    check_counts(&f, 3579, 0, 3579);
    assert_eq!(count(&f, "log_bytes"), 3579 * 300);
}

#[test]
fn the_map_view_synced_by_the_system_says_so() {
    let dir = scratch("os");
    let f = fields(&[
        "--store",
        "map",
        "--sync",
        "os",
        "--entries",
        "2000",
        "--lookups",
        "100",
        "--dir",
        path(&dir),
    ]);
    assert_eq!(f["sync"], "os");
    check_counts(&f, 2000, 0, 2000);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_log_the_load_did_not_write_or_whose_last_record_differs_is_refused() {
    let dir = scratch("strange-log");
    let d = path(&dir);
    // A folder for the log that holds something, with no mark of the load.
    let stray = dir.join("log").join("stray");
    std::fs::create_dir_all(dir.join("log")).expect("the log's folder");
    std::fs::write(&stray, b"not a log").expect("a stray file");
    let (text, ok, errors) = run(&[
        "--store",
        "mem",
        "--log",
        "disk",
        "--entries",
        "100",
        "--dir",
        d,
    ]);
    assert!(!ok, "{text}");
    assert!(
        errors.contains("holds a log this load did not write"),
        "{errors}"
    );
    assert!(stray.exists(), "what the load did not write is left alone");
    std::fs::remove_dir_all(&dir).expect("the test's folder");

    // A log written for 700 keys, whose mark then says a key for each record:
    // its last record is not the one a key for each record gives.
    let (text, ok, errors) = run(&[
        "--store",
        "mem",
        "--log",
        "disk",
        "--entries",
        "1500",
        "--keys",
        "700",
        "--dir",
        d,
    ]);
    assert!(ok, "{text}\n{errors}");
    std::fs::write(
        dir.join("log-written-for"),
        "keys random, one for each record\n",
    )
    .expect("the mark");
    let (text, ok, errors) = run(&[
        "--store",
        "mem",
        "--log",
        "disk",
        "--entries",
        "1500",
        "--dir",
        d,
    ]);
    assert!(!ok, "{text}");
    assert!(
        errors.contains("its last record is not the one this load writes"),
        "{errors}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
