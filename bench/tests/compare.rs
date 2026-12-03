//! The zero-rs driver of the load shape that `bench/compare/README.md`
//! writes out, run at tiny sizes at each of its three levels: every message
//! of a run is accounted for, and the line of a run has the fields the page
//! names, in its order.

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use zero_rs_bench::LocalGroup;
use zero_rs_bench::compare::{self, Level, Shape};
use zr_runtime::Outcome;
use zr_testkit::ledger::{Answer, Query};

/// The fields the page names for the line of a run, in its order.
const FIELDS: [&str; 23] = [
    "system",
    "version",
    "level",
    "nodes",
    "transport",
    "payload",
    "rate",
    "seconds",
    "warmup",
    "scheduled",
    "acked",
    "refused",
    "unanswered",
    "unsent",
    "missed",
    "behind_max_ns",
    "count",
    "mean_ns",
    "p50_ns",
    "p99_ns",
    "p99.9_ns",
    "p99.99_ns",
    "max_ns",
];

/// The fields the zero-rs driver adds after them.
const OWN: [&str; 3] = ["durability", "storage", "sync"];

/// A run of a fifth of a second after a tenth of warm-up: 100 messages of
/// 64 bytes, after 50 that are not measured.
const TINY: [&str; 8] = [
    "--payload",
    "64",
    "--rate",
    "500",
    "--seconds",
    "0.2",
    "--warmup",
    "0.1",
];

/// Runs `zr-bench compare` with `args` and returns what it printed, whether
/// it ended well, and what it wrote of errors.
fn run(args: &[&str]) -> (String, bool, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .arg("compare")
        .args(args)
        .output()
        .expect("the benchmark ran");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The one line of a run that starts with `compare `, as its fields in the
/// order they were printed.
fn line_of(text: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("compare "))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    lines[0]
        .split(' ')
        .skip(1)
        .map(|field| {
            let (name, value) = field
                .split_once('=')
                .unwrap_or_else(|| panic!("{field:?} is not name=value in {:?}", lines[0]));
            assert!(!value.is_empty(), "{field:?} in {:?}", lines[0]);
            (name.to_string(), value.to_string())
        })
        .collect()
}

/// The value of the field `name`.
fn value<'a>(fields: &'a [(String, String)], name: &str) -> &'a str {
    fields
        .iter()
        .find(|(field, _)| field == name)
        .map(|(_, value)| value.as_str())
        .unwrap_or_else(|| panic!("no field {name} in {fields:?}"))
}

/// The value of the field `name`, which is a whole number.
fn whole(fields: &[(String, String)], name: &str) -> u64 {
    value(fields, name)
        .parse()
        .unwrap_or_else(|_| panic!("{name} is not a whole number in {fields:?}"))
}

/// Checks what every run's line must hold, whatever the level: the fields
/// in their order, every message of the run accounted for, and latencies
/// that are whole numbers of nanoseconds in the order of their percentiles.
fn check(fields: &[(String, String)], level: &str, nodes: u64) {
    let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
    let expected: Vec<&str> = FIELDS.iter().chain(OWN.iter()).copied().collect();
    assert_eq!(names, expected);
    assert_eq!(value(fields, "system"), "zero-rs");
    assert_eq!(value(fields, "version"), env!("CARGO_PKG_VERSION"));
    assert_eq!(value(fields, "level"), level);
    assert_eq!(whole(fields, "nodes"), nodes);
    assert_eq!(value(fields, "transport"), "inproc");
    assert_eq!(whole(fields, "payload"), 64);
    assert_eq!(whole(fields, "rate"), 500);
    assert_eq!(value(fields, "seconds"), "0.2");
    assert_eq!(value(fields, "warmup"), "0.1");
    assert_eq!(whole(fields, "scheduled"), 100);
    let acked = whole(fields, "acked");
    let missed = whole(fields, "missed");
    assert_eq!(acked + missed, 100, "{fields:?}");
    assert_eq!(
        whole(fields, "refused") + whole(fields, "unanswered") + whole(fields, "unsent"),
        missed,
        "{fields:?}"
    );
    assert_eq!(whole(fields, "count"), acked, "{fields:?}");
    let _ = whole(fields, "behind_max_ns");
    let _ = whole(fields, "mean_ns");
    let times: Vec<u64> = ["p50_ns", "p99_ns", "p99.9_ns", "p99.99_ns", "max_ns"]
        .iter()
        .map(|name| whole(fields, name))
        .collect();
    assert!(times.is_sorted(), "{fields:?}");
    if acked > 0 {
        assert!(times[0] > 0, "{fields:?}");
        assert!(whole(fields, "mean_ns") <= times[4], "{fields:?}");
    }
}

/// The whole number written just before `words` in `text`, at their first
/// place.
fn number_before(text: &str, words: &str) -> u64 {
    let (head, _) = text
        .split_once(words)
        .unwrap_or_else(|| panic!("no {words:?} in {text:?}"));
    head.rsplit(' ')
        .next()
        .and_then(|number| number.parse().ok())
        .unwrap_or_else(|| panic!("no number before {words:?} in {text:?}"))
}

/// What the log of node `node` did for the batches it appended, as the
/// node's line of syncs says: the batches, their durable writes, their file
/// syncs and their directory syncs, apart from what the store did as it
/// opened and for its other operations.
fn appended_by(text: &str, node: usize) -> [u64; 4] {
    let head = format!("syncs of node {node}: ");
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix(head.as_str()))
        .unwrap_or_else(|| panic!("no line that starts {head:?} in {text}"));
    // The appends come before the first `;`, the other operations after.
    let appends = line.split(';').next().unwrap_or_default();
    [
        " batches appended",
        " durable writes",
        " file syncs",
        " directory syncs",
    ]
    .map(|words| number_before(appends, words))
}

/// The line of a run that starts with `head`.
fn line_starting<'a>(text: &'a str, head: &str) -> &'a str {
    text.lines()
        .find(|line| line.starts_with(head))
        .unwrap_or_else(|| panic!("no line that starts {head:?} in {text}"))
}

/// A directory of this test's own, which is not there yet.
fn fresh_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("zr-bench-compare-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn a_run_without_a_wait_for_the_disk_acknowledges_every_message() {
    let (text, ok, errors) = run(&[&["--level", "none"][..], &TINY[..]].concat());
    assert!(ok, "{text}\n{errors}");
    let fields = line_of(&text);
    check(&fields, "none", 1);
    assert_eq!(whole(&fields, "acked"), 100, "{text}");
    assert_eq!(whole(&fields, "missed"), 0, "{text}");
    let own: Vec<&str> = OWN.iter().map(|name| value(&fields, name)).collect();
    assert_eq!(own, ["strict", "memory", "none"]);
    // The lines for a person to read are there too.
    assert!(
        text.contains("compare, level none: one writer, messages of 64 bytes, 500 a second"),
        "{text}"
    );
    assert!(
        text.contains("  100 messages due: 100 acknowledged, 0 refused, 0 unanswered, 0 unsent"),
        "{text}"
    );

    // With a directory the log is on disk, and an acknowledgement still
    // does not wait for it.
    let dir = fresh_dir("none");
    let path = dir.to_str().expect("a path in UTF-8");
    let (text, ok, errors) = run(&[&["--level", "none", "--dir", path][..], &TINY[..]].concat());
    assert!(ok, "{text}\n{errors}");
    let fields = line_of(&text);
    check(&fields, "none", 1);
    assert_eq!(whole(&fields, "acked"), 100, "{text}");
    let own: Vec<&str> = OWN.iter().map(|name| value(&fields, name)).collect();
    assert_eq!(own, ["relaxed", "dir", "full"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_run_that_waits_for_the_disk_acknowledges_every_message() {
    let dir = fresh_dir("disk");
    let path = dir.to_str().expect("a path in UTF-8");
    let (text, ok, errors) = run(&[&["--level", "disk", "--dir", path][..], &TINY[..]].concat());
    assert!(ok, "{text}\n{errors}");
    let fields = line_of(&text);
    check(&fields, "disk", 1);
    assert_eq!(whole(&fields, "acked"), 100, "{text}");
    assert_eq!(whole(&fields, "missed"), 0, "{text}");
    let own: Vec<&str> = OWN.iter().map(|name| value(&fields, name)).collect();
    assert_eq!(own, ["strict", "dir", "full"]);
    assert!(text.contains("strict durability"), "{text}");
    assert!(text.contains("storage: "), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_run_that_waits_for_a_majority_of_three_nodes_accounts_for_every_message() {
    let dir = fresh_dir("quorum");
    let path = dir.to_str().expect("a path in UTF-8");
    let (text, ok, errors) = run(&[&["--level", "quorum", "--dir", path][..], &TINY[..]].concat());
    assert!(ok, "{text}\n{errors}");
    let fields = line_of(&text);
    check(&fields, "quorum", 3);
    // A primary that steps down during the run refuses what it is sent, so
    // only a run that refused nothing is held to every message.
    assert!(whole(&fields, "acked") > 0, "{text}");
    if whole(&fields, "refused") == 0 {
        assert_eq!(whole(&fields, "acked"), 100, "{text}");
    }
    let own: Vec<&str> = OWN.iter().map(|name| value(&fields, name)).collect();
    assert_eq!(own, ["strict", "dir", "full"]);
    assert!(
        text.contains("a group of 3 on the loopback interface"),
        "{text}"
    );
    for node in 0..3 {
        assert!(dir.join(format!("node{node}")).is_dir(), "node {node}");
        assert!(
            text.contains(&format!("storage of node {node}: ")),
            "{text}"
        );
    }
    // A majority of the nodes, at least, made the batches it was sent
    // durable: written, then synced, file and directory. What a store did as
    // it opened is not counted here.
    let synced = (0..3)
        .filter(|&node| appended_by(&text, node).iter().all(|&n| n > 0))
        .count();
    assert!(synced >= 2, "{synced} nodes synced the batches: {text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_head_of_a_group_run_names_only_the_storage_its_nodes_honour() {
    let dir = fresh_dir("quorum-head");
    let path = dir.to_str().expect("a path in UTF-8");
    let (text, ok, errors) = run(&[&["--level", "quorum", "--dir", path][..], &TINY[..]].concat());
    assert!(ok, "{text}\n{errors}");
    let head = line_starting(&text, "a group of 3 on the loopback interface");
    assert!(head.contains("sync Full"), "{head}");
    // The nodes' logs make plain writes and syncs only, which none of
    // these change.
    for unused in ["io_uring", " ring ", "direct I/O", "shared full flushes"] {
        assert!(!head.contains(unused), "{unused:?} in {head}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_group_run_names_the_ports_its_nodes_bound() {
    let dir = fresh_dir("quorum-ports");
    let path = dir.to_str().expect("a path in UTF-8");
    let (text, ok, errors) = run(&[&["--level", "quorum", "--dir", path][..], &TINY[..]].concat());
    assert!(ok, "{text}\n{errors}");
    let head = "the nodes listen for each other at ";
    let line = line_starting(&text, head);
    let listed = line[head.len()..]
        .split_once(", by node")
        .unwrap_or_else(|| panic!("{line}"))
        .0;
    let addresses: Vec<std::net::SocketAddr> = listed
        .split(", ")
        .map(|address| address.parse().unwrap_or_else(|_| panic!("{line}")))
        .collect();
    assert_eq!(addresses.len(), 3, "{line}");
    for address in &addresses {
        assert!(address.ip().is_loopback(), "{line}");
        assert_ne!(address.port(), 0, "{line}");
    }
    let mut ports: Vec<u16> = addresses.iter().map(std::net::SocketAddr::port).collect();
    ports.sort_unstable();
    ports.dedup();
    assert_eq!(ports.len(), 3, "{line}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_group_is_refused_the_options_of_writes_its_nodes_do_not_make() {
    let dir = fresh_dir("quorum-refused");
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
            let args = [
                &["--level", "quorum", "--dir", path][..],
                &option[..],
                &TINY[..],
            ]
            .concat();
            let (text, ok, errors) = run(&args);
            let refused = !ok
                && errors.contains(&format!("{}: ", option[0]))
                && errors.contains("--level quorum");
            (!refused).then(|| format!("{option:?}: {errors}{text}"))
        })
        .collect();
    assert!(taken.is_empty(), "{taken:#?}");
    // Nothing was started, so nothing was written.
    assert!(!dir.exists());
}

#[test]
fn the_writer_of_a_group_sends_every_message_to_the_primary_once() {
    let shape = Shape {
        payload: 64,
        rate: 500,
        run: Duration::from_millis(200),
        warmup: Duration::from_millis(100),
        grace: Duration::from_secs(30),
    };
    let group = LocalGroup::start(1, &[]).expect("the group did not start");
    group
        .wait_ready(Duration::from_secs(30))
        .expect("the group became ready");
    let measured = compare::write_to_group(&group, &shape);
    assert_eq!(measured.scheduled, 100);
    assert_eq!(measured.acked + measured.missed(), 100, "{measured}");
    assert_eq!(measured.latency.count(), measured.acked);
    assert!(measured.acked > 0, "{measured}");
    // Each message adds 1 to the one account, the warm-up's 50 too.
    if measured.missed() == 0 {
        let primary = group.handle_for(compare::KEY.as_bytes());
        match primary.query(compare::KEY, Query::Balance).wait() {
            Outcome::Answer {
                answer: Answer(balance),
                ..
            } => assert_eq!(balance, 150),
            // The primary moved after the run.
            Outcome::Refused(_) => {}
            other => panic!("expected an answer, got {other:?}"),
        }
    }
    let line = compare::line(Level::Quorum, &shape, &measured, "");
    assert!(
        line.contains(" level=quorum nodes=3 transport=inproc payload=64 rate=500 "),
        "{line}"
    );
    assert!(line.contains(" max_ns=") && !line.ends_with(' '), "{line}");
    group.shutdown();
}

#[test]
fn a_level_is_refused_what_it_cannot_honour() {
    let dir = fresh_dir("refused");
    let path = dir.to_str().expect("a path in UTF-8");
    let refused: [(&[&str], &str); 10] = [
        (&[], "--level none, disk or quorum"),
        (&["--level", "fsync"], "--level none, disk or quorum"),
        (
            &["--level", "disk"],
            "--level disk: an acknowledgement waits for the disk",
        ),
        (
            &["--level", "quorum"],
            "--level quorum: an acknowledgement waits for the disk",
        ),
        (
            &["--level", "disk", "--dir", path, "--sync", "os"],
            "--sync os leaves the flush to the operating system",
        ),
        (&["--level", "none", "--sync", "full"], "there is no --dir"),
        (
            &["--level", "quorum", "--dir", path, "--bell", "off"],
            "--bell: the nodes of --level quorum",
        ),
        (&["--level", "none", "--payload", "7"], "8 at least"),
        (&["--level", "none", "--rate", "0"], "0 messages a second"),
        (
            &["--level", "none", "--keys", "5"],
            "--keys: no such option",
        ),
    ];
    for (args, why) in refused {
        let (text, ok, errors) = run(args);
        assert!(!ok, "{args:?}: {text}");
        assert!(errors.contains(why), "{args:?}: {errors}");
        assert!(!text.contains("compare system="), "{args:?}: {text}");
    }
    // Nothing was started, so nothing was written.
    assert!(!dir.exists());
    // The other runs do not take it for one of their options.
    let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .args(["closed", "--level", "none"])
        .output()
        .expect("the benchmark ran");
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--level: no such option"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
