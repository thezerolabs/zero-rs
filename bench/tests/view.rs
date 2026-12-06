//! `zr-bench view` at the smallest sizes: each store it takes by name, keys
//! in order and at random, a log made as it is read and a log on disk, a
//! log on disk taken up again from a position, and the lines it refuses.
//! What a run leaves on disk is checked too: a run that ends well removes
//! its view, a run cut short by a panic or a signal removes everything it
//! wrote, even while it writes, a log it found and wrote past the end of is
//! cut back to where it was found however the run ends, a folder it would
//! make that is there already is refused and left, and a run that would fill
//! more than half the free disk is refused before it writes. Only counts and
//! names are checked here, never a rate:
//! the figures of a run this small, on a machine that builds other things,
//! say nothing.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The fields of the line a run ends with, in the order it prints them.
const FIELDS: [&str; 45] = [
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
    "busy_lookups",
    "busy_get_p50_ns",
    "busy_get_p99_ns",
    "busy_get_max_ns",
    "busy_call_p50_ns",
    "busy_call_p99_ns",
    "busy_call_max_ns",
    "clock_ns",
    "scanned",
    "scan_s",
    "scan_per_s",
    "open_warm_s",
    "rss_bytes_per_entry",
    "source_warm_per_s",
];

/// Runs `zr-bench view` with `args` and returns what it printed, whether it
/// ended well, and what it wrote of errors.
fn run(args: &[&str]) -> (String, bool, String) {
    run_with(args, &[])
}

/// As [`run`], with the variables `env`.
fn run_with(args: &[&str], env: &[(&str, &str)]) -> (String, bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .arg("view")
        .args(args)
        .envs(env.iter().copied())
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
    fields_with(args, &[])
}

/// As [`fields`], with the variables `env`.
fn fields_with(args: &[&str], env: &[(&str, &str)]) -> HashMap<String, String> {
    let (text, ok, errors) = run_with(args, env);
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

/// Runs `zr-bench view` with `args` and the variables `env`, and returns
/// what it printed, its exit code and what it wrote of errors; or none if it
/// was still running after `secs`, when it is stopped.
fn run_within(
    args: &[&str],
    env: &[(&str, &str)],
    secs: u64,
) -> Option<(String, Option<i32>, String)> {
    run_through(&[], args, env, secs)
}

/// As [`run_within`], with the benchmark started by the command `through`
/// when it names one.
fn run_through(
    through: &[&str],
    args: &[&str],
    env: &[(&str, &str)],
    secs: u64,
) -> Option<(String, Option<i32>, String)> {
    let bench = env!("CARGO_BIN_EXE_zr-bench");
    let mut command = match through.split_first() {
        Some((first, rest)) => {
            let mut command = Command::new(first);
            command.args(rest).arg(bench);
            command
        }
        None => Command::new(bench),
    };
    let mut child = command
        .arg("view")
        .args(args)
        .envs(env.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the benchmark started");
    let deadline = Instant::now() + Duration::from_secs(secs);
    let status = loop {
        if let Some(status) = child.try_wait().expect("the benchmark's state") {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let status = status?;
    let mut text = String::new();
    let mut errors = String::new();
    let _ = child
        .stdout
        .take()
        .expect("piped")
        .read_to_string(&mut text);
    let _ = child
        .stderr
        .take()
        .expect("piped")
        .read_to_string(&mut errors);
    Some((text, status.code(), errors))
}

/// Whether `path` is a folder with anything in it.
fn holds_anything(path: &Path) -> bool {
    std::fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_some())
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
    // Lookups while the view is fed are made only when asked for.
    for name in [
        "busy_lookups",
        "busy_get_p50_ns",
        "busy_get_p99_ns",
        "busy_get_max_ns",
        "busy_call_p50_ns",
        "busy_call_p99_ns",
        "busy_call_max_ns",
    ] {
        assert!(
            f[name] == "none" || f[name].parse::<u64>().is_ok(),
            "{name}={}",
            f[name]
        );
    }
    assert!(number(f, "source_warm_per_s") > 0.0);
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
    assert!(number(&f, "open_warm_s") >= 0.0);
    // No lookups while it was fed were asked for.
    assert_eq!(f["busy_lookups"], "none");
    // The view is removed once it is measured.
    assert!(!dir.join("view").exists(), "the view was left");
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
    assert_eq!(f["open_warm_s"], "none");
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

    // The view is removed once it is measured, and the log stays: the next
    // run reads the same log from a position, into a view that starts empty
    // there.
    assert!(!dir.join("view").exists(), "the view was left");
    assert!(holds_anything(&dir.join("log")), "the log was not kept");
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
    assert!(!dir.join("view").exists(), "the view was left");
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

/// Checks that the log on disk under `dir` holds `records` records and no
/// more: a run of that many finds it, and a view is fed all of them from it,
/// and a run of one more writes past its end.
fn holds_records(dir: &Path, records: u64) {
    let asked = records.to_string();
    let args = |entries| {
        [
            "--store",
            "mem",
            "--log",
            "disk",
            "--entries",
            entries,
            "--lookups",
            "200",
            "--dir",
            path(dir),
        ]
    };
    let f = fields(&args(&asked));
    assert_eq!(f["log_made"], "found", "a run of {records}");
    check_counts(&f, records, 0, records);
    let more = (records + 1).to_string();
    let f = fields(&args(&more));
    assert_eq!(f["log_made"], "extended", "a run of {more}");
}

#[test]
fn a_log_a_run_found_is_cut_back_to_where_it_was_found_however_the_run_ends() {
    let dir = scratch("found");
    let d = path(&dir);
    let args = |entries| {
        [
            "--store",
            "mem",
            "--log",
            "disk",
            "--entries",
            entries,
            "--lookups",
            "200",
            "--dir",
            d,
        ]
    };
    // A log of 3,000 records in segments of 1 MiB, which a run that writes
    // past its end soon fills, and makes new ones.
    let small = [("ZR_BENCH_VIEW_SMALL_SEGMENTS", "1")];
    let f = fields_with(&args("3000"), &small);
    assert_eq!(f["log_made"], "written");
    holds_records(&dir, 3000);

    // A run stopped by a signal as it writes past the end, once it has made
    // new segment files.
    let ran = run_within(
        &args("40000"),
        &[("ZR_BENCH_VIEW_FAIL", "term-while-writing")],
        300,
    );
    let (text, code, errors) = ran.expect("the run ended");
    assert!(errors.contains("sends itself SIGTERM"), "{errors}");
    assert_eq!(code, Some(128 + 15), "{text}\n{errors}");
    assert!(!errors.contains("not cut back"), "{errors}");
    holds_records(&dir, 3000);

    // A run cut short by a panic after take-in.
    let (text, ok, errors) = run_with(&args("4000"), &[("ZR_BENCH_VIEW_FAIL", "panic")]);
    assert!(!ok, "{text}");
    assert!(errors.contains("cut short after take-in"), "{errors}");
    assert!(!errors.contains("not cut back"), "{errors}");
    holds_records(&dir, 3000);

    // A run that ends well.
    let f = fields(&args("4000"));
    assert_eq!(f["log_made"], "extended");
    check_counts(&f, 4000, 0, 4000);
    holds_records(&dir, 3000);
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
    // A view left in the folder, which the load did not write.
    let stray = dir.join("view").join("stray");
    std::fs::create_dir_all(dir.join("view")).expect("the view's folder");
    std::fs::write(&stray, b"").expect("a stray file");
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
            "is there already",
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
    assert!(stray.exists(), "what the load did not write is left alone");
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
    assert!(errors.contains("is there already"), "{errors}");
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

#[test]
fn a_run_that_would_write_more_than_half_the_free_disk_is_refused_before_it_writes() {
    let dir = scratch("too-big");
    let d = path(&dir);
    let lines: [&[&str]; 2] = [
        &[
            "--store",
            "map",
            "--entries",
            "1000000000000000",
            "--dir",
            d,
        ],
        &[
            "--store",
            "mem",
            "--log",
            "disk",
            "--gib",
            "1000000000",
            "--dir",
            d,
        ],
    ];
    for args in lines {
        let ran = run_within(args, &[], 20);
        let wrote = holds_anything(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        let (text, code, errors) =
            ran.unwrap_or_else(|| panic!("{args:?}: still running after 20 s"));
        assert_ne!(code, Some(0), "{args:?}: {text}");
        assert!(
            errors.contains("not enough free disk"),
            "{args:?}: {errors}"
        );
        assert!(!wrote, "{args:?}: wrote under --dir before it was refused");
    }
}

#[test]
fn a_run_cut_short_by_a_panic_leaves_nothing_under_its_folder() {
    let dir = scratch("panic");
    let ran = run_within(
        &[
            "--store",
            "map",
            "--log",
            "disk",
            "--entries",
            "3000",
            "--dir",
            path(&dir),
        ],
        &[("ZR_BENCH_VIEW_FAIL", "panic")],
        300,
    );
    let left = holds_anything(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    let (text, code, errors) = ran.expect("the run ended");
    assert_ne!(code, Some(0), "{text}");
    assert!(errors.contains("ZR_BENCH_VIEW_FAIL"), "{errors}");
    assert!(!left, "the run left files under its folder");
}

#[test]
fn a_run_stopped_by_sigterm_removes_what_it_wrote_and_ends_with_the_signals_code() {
    let dir = scratch("term");
    let mut child = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .args([
            "view",
            "--store",
            "map",
            "--log",
            "disk",
            "--entries",
            "3000",
            "--dir",
            path(&dir),
        ])
        .env("ZR_BENCH_VIEW_FAIL", "wait")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the benchmark started");
    // The run says when it waits, its log written and its view fed.
    let mut errors = BufReader::new(child.stderr.take().expect("piped"));
    let mut waits = false;
    let mut line = String::new();
    while !waits && errors.read_line(&mut line).expect("its errors") > 0 {
        waits = line.contains("waits, as ZR_BENCH_VIEW_FAIL asks");
        line.clear();
    }
    let wrote = holds_anything(&dir.join("view")) && holds_anything(&dir.join("log"));
    let _ = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status();
    let status = child.wait().expect("the benchmark ended");
    let left = holds_anything(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(waits, "the run did not say it waits");
    assert!(wrote, "the run had not written its log and view");
    // 128 and the signal's number, as a shell gives it.
    assert_eq!(status.code(), Some(143), "{status:?}");
    assert!(!left, "the run left files under its folder");
}

#[test]
fn a_folder_the_run_would_make_that_is_there_already_is_refused_and_left_as_it_is() {
    // The run makes its view, and a log it writes from nothing, each in a
    // folder of its own, which it removes whole when it is cut short. A
    // folder there already, even empty, is not the run's to fill or remove.
    let dir = scratch("there");
    let d = path(&dir);
    let lines: [(&str, &[&str]); 2] = [
        ("view", &["--store", "map", "--entries", "100", "--dir", d]),
        (
            "log",
            &[
                "--store",
                "mem",
                "--log",
                "disk",
                "--entries",
                "100",
                "--dir",
                d,
            ],
        ),
    ];
    for (folder, args) in lines {
        let there = dir.join(folder);
        std::fs::create_dir_all(&there).expect("the folder");
        let (text, ok, errors) = run(args);
        let kept = there.is_dir();
        let written = holds_anything(&there);
        let _ = std::fs::remove_dir(&there);
        let beside = holds_anything(&dir);
        assert!(!ok, "{args:?}: {text}");
        assert!(errors.contains("is there already"), "{args:?}: {errors}");
        assert!(kept, "{args:?}: the folder was removed");
        assert!(!written, "{args:?}: the run wrote in the folder");
        assert!(!beside, "{args:?}: the run wrote beside the folder");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Runs a map view fed from a log on disk which sends itself `signal`, TERM
/// or INT, as it writes the log, once the log has made a new segment file,
/// and goes on writing; and checks that the run ends with 128 and the
/// signal's number, and that the folder it made is gone, with all it held.
fn stopped_while_writing(signal: &str, number: i32) {
    let dir = scratch(&format!("{}-writing", signal.to_lowercase()));
    let hook = format!("{}-while-writing", signal.to_lowercase());
    // On Linux a command run in the background, as the tests may be, ignores
    // SIGINT, and the run leaves it so: it starts here with the default.
    let through: &[&str] = if signal == "INT" && cfg!(target_os = "linux") {
        &["env", "--default-signal=INT"]
    } else {
        &[]
    };
    let ran = run_through(
        through,
        &[
            "--store",
            "map",
            "--log",
            "disk",
            "--entries",
            "40000",
            "--dir",
            path(&dir),
        ],
        &[("ZR_BENCH_VIEW_FAIL", hook.as_str())],
        300,
    );
    let left = dir.exists();
    let _ = std::fs::remove_dir_all(&dir);
    let (text, code, errors) = ran.expect("the run ended");
    assert!(
        errors.contains(&format!("sends itself SIG{signal}")),
        "{errors}"
    );
    assert_eq!(code, Some(128 + number), "{text}\n{errors}");
    assert!(!errors.contains("not removed"), "{errors}");
    assert!(!left, "the run left the folder it made");
}

#[test]
fn a_run_stopped_by_sigterm_as_it_writes_its_log_leaves_no_folder_of_its_own() {
    stopped_while_writing("TERM", 15);
}

#[test]
fn a_run_stopped_by_sigint_as_it_writes_its_log_leaves_no_folder_of_its_own() {
    stopped_while_writing("INT", 2);
}

#[test]
fn lookups_made_while_the_view_is_fed_are_timed_beside_those_of_a_still_view() {
    let dir = scratch("busy");
    let f = fields(&[
        "--store",
        "map",
        "--entries",
        "20000",
        "--busy-lookups",
        "20000",
        "--lookups",
        "100",
        "--dir",
        path(&dir),
    ]);
    check_counts(&f, 20000, 0, 20000);
    assert!(count(&f, "busy_lookups") > 0);
    assert!(count(&f, "busy_get_p99_ns") >= count(&f, "busy_get_p50_ns"));
    assert!(count(&f, "busy_get_max_ns") >= count(&f, "busy_get_p99_ns"));
    // The time in the call is part of the time from when the lookup was
    // due, lookup by lookup, so each of its figures is at most the other's.
    assert!(count(&f, "busy_call_max_ns") >= count(&f, "busy_call_p99_ns"));
    assert!(count(&f, "busy_call_p99_ns") >= count(&f, "busy_call_p50_ns"));
    for figure in ["p50", "p99", "max"] {
        let call = count(&f, &format!("busy_call_{figure}_ns"));
        let due = count(&f, &format!("busy_get_{figure}_ns"));
        assert!(call <= due, "{figure}: {call} in the call, {due} from due");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
