//! One caller that sends one command at a time is busy with a command for
//! nearly all of its run, so the mean latency it reports, multiplied by the
//! commands it got through each second, is a little under 1: as far under
//! as the caller spends between taking one answer and starting the clock of
//! the next command. It is never over 1, since the commands do not overlap.

use std::time::Duration;

use zero_rs_bench::{LocalGroup, Report, closed_loop, group_loop};
use zr_runtime::Runtime;
use zr_testkit::Ledger;

/// The mean latency of `report`, in seconds, times its commands a second.
fn mean_times_rate(report: &Report) -> f64 {
    report.latency.mean() / 1e9 * report.rate()
}

#[test]
fn the_mean_latency_of_one_caller_at_a_time_times_its_rate_is_at_most_one() {
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .memory()
        .start()
        .expect("the runtime did not start");
    let handle = runtime.handle();
    let report = closed_loop(&handle, 1, 1, 100, Duration::from_millis(500));
    let product = mean_times_rate(&report);
    println!("closed, 1 x 1: mean latency x rate = {product:.3}\n{report}");
    assert!(report.ops > 0 && report.failed == 0, "{report}");
    assert!(product > 0.0 && product <= 1.0, "{product}: {report}");
    drop(handle);
    runtime.shutdown();

    let group = LocalGroup::start(2, &[]).expect("the group did not start");
    group
        .wait_ready(Duration::from_secs(30))
        .expect("the group became ready");
    let report = group_loop(&group, 1, 1, 100, Duration::from_millis(500));
    let product = mean_times_rate(&report);
    println!("cluster, 1 x 1: mean latency x rate = {product:.3}\n{report}");
    assert!(report.ops > report.failed, "{report}");
    assert!(product > 0.0 && product <= 1.0, "{product}: {report}");
    group.shutdown();
}
