//! One caller that sends one command at a time is busy with a command for
//! nearly all of its run, so the mean latency it reports, multiplied by the
//! commands it got through each second, is a little under 1: as far under
//! as the caller spends between taking one answer and starting the clock of
//! the next command. It is never over 1, since the commands do not overlap.
//!
//! How far under 1 it is depends on the machine and on what else runs on
//! it, so these tests hold it to the bound and print it.

use std::process::Command;
use std::time::Duration;

use zero_rs_bench::{Load, LocalGroup, closed_loop, group_loop};
use zr_runtime::Runtime;
use zr_testkit::Ledger;

#[test]
fn the_mean_latency_of_one_caller_at_a_time_times_its_rate_is_at_most_one() {
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .memory()
        .start()
        .expect("the runtime did not start");
    let handle = runtime.handle();
    let load = Load::deposits(100);
    let report = closed_loop(&handle, 1, 1, &load, Duration::from_millis(500));
    let product = report.on_their_way();
    println!("closed, 1 x 1: mean latency x rate = {product:.3}\n{report}");
    assert!(report.ops > 0 && report.failed == 0, "{report}");
    assert_eq!(report.latency.count(), report.ops, "{report}");
    assert_eq!(report.at_most, Some(1));
    assert!(product > 0.0 && product <= 1.0, "{product}: {report}");
    assert!(report.to_string().ends_with(", of at most 1"), "{report}");

    // Callers that keep more on their way show more, and never more than
    // they keep.
    let report = closed_loop(&handle, 2, 4, &load, Duration::from_millis(200));
    let product = report.on_their_way();
    println!("closed, 2 x 4: mean latency x rate = {product:.3}\n{report}");
    assert_eq!(report.at_most, Some(8));
    assert!(product > 0.0 && product <= 8.0, "{product}: {report}");
    drop(handle);
    runtime.shutdown();

    let group = LocalGroup::start(2, &[]).expect("the group did not start");
    group
        .wait_ready(Duration::from_secs(30))
        .expect("the group became ready");
    let report = group_loop(&group, 1, 1, &load, Duration::from_millis(500));
    let product = report.on_their_way();
    println!("cluster, 1 x 1: mean latency x rate = {product:.3}\n{report}");
    assert!(report.ops > report.failed, "{report}");
    assert_eq!(report.at_most, Some(1));
    assert!(product > 0.0 && product <= 1.0, "{product}: {report}");
    group.shutdown();
}

/// The mean latency times the rate that `text` prints for the run whose
/// first line starts with `header`, and the line it is printed on.
fn product_after(text: &str, header: &str) -> (f64, String) {
    const LABEL: &str = "  mean latency x rate: ";
    let mut lines = text.lines().skip_while(|line| !line.starts_with(header));
    let line = lines
        .find(|line| line.starts_with(LABEL))
        .unwrap_or_else(|| panic!("no product after {header:?} in:\n{text}"));
    let figure = line[LABEL.len()..]
        .split(' ')
        .next()
        .and_then(|figure| figure.parse().ok())
        .unwrap_or_else(|| panic!("no figure in {line:?}"));
    (figure, line.to_string())
}

#[test]
fn the_benchmark_prints_the_product_of_each_run_and_one_caller_at_a_time_stays_under_one() {
    let output = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .args([
            "closed",
            "--partitions",
            "2",
            "--seconds",
            "0.3",
            "--keys",
            "5",
        ])
        .args(["--threads", "2", "--depth", "4"])
        .output()
        .expect("zr-bench ran");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{text}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let (product, line) = product_after(&text, "closed loop: 2 threads x 4 on their way");
    assert!(line.ends_with(", of at most 8"), "{line}");
    assert!(product > 0.0 && product <= 8.0, "{line}");
    let (product, line) = product_after(&text, "closed loop: 1 threads x 1 on their way");
    println!("zr-bench closed, 1 x 1: {}", line.trim_start());
    assert!(line.ends_with(", of at most 1"), "{line}");
    assert!(product > 0.0 && product <= 1.0, "{line}");
    // The latencies are printed with their mean and how many there were.
    let latencies: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("  latency µs: "))
        .collect();
    assert_eq!(latencies.len(), 2, "{text}");
    for line in latencies {
        assert!(
            line.contains("  mean ") && line.contains("  samples "),
            "{line}"
        );
    }
}
