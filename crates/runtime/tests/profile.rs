//! The profiles. In the frugal one, the default, a partition with nothing to
//! do sleeps; in the latency one it never does, and it must be pinned.
//!
//! A runtime in the latency profile takes a whole processor for each
//! partition while it runs, so the tests that start one run one at a time,
//! keep their runs short, wait for no answer without a limit, and end the
//! runtime on every path (dropping it ends it).

use std::time::Duration;

use zero_rs_runtime::{Outcome, Profile, Runtime, RuntimeError, Sleeps};
use zr_testkit::ledger::{Command, Ledger};

/// The longest any one answer is waited for.
const ANSWER: Duration = Duration::from_secs(10);

/// Sends a command for each of `keys` keys, spread over the partitions, and
/// waits for each answer.
fn send(runtime: &Runtime<Ledger>, keys: usize) {
    let handle = runtime.handle();
    for k in 0..keys {
        match handle
            .command(format!("k{k}"), Command::Memo(vec![7; 64]))
            .wait_timeout(ANSWER)
        {
            Ok(Outcome::Accepted { .. }) => {}
            Ok(other) => panic!("a command was not accepted: {other:?}"),
            Err(_) => panic!("a command had no answer in {ANSWER:?}"),
        }
    }
}

/// How often each partition has slept so far.
fn sleeps(runtime: &Runtime<Ledger>) -> Vec<Sleeps> {
    let handle = runtime.handle();
    (0..handle.partitions())
        .map(|partition| handle.sleeps(partition))
        .collect()
}

#[test]
fn every_partition_in_the_frugal_profile_has_parked_after_a_second_without_load() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(4)
        .start()
        .unwrap();
    assert_eq!(runtime.config().profile, Profile::Frugal);
    send(&runtime, 64);
    std::thread::sleep(Duration::from_secs(1));
    let slept = sleeps(&runtime);
    runtime.shutdown();
    for (partition, slept) in slept.iter().enumerate() {
        assert!(slept.parked > 0, "partition {partition}: {slept:?}");
    }
}

#[test]
fn the_latency_profile_refuses_to_start_with_partitions_that_are_not_pinned() {
    let started = Runtime::builder(Ledger)
        .memory()
        .profile(Profile::Latency)
        .start();
    match started {
        Err(RuntimeError::Config(why)) => assert!(why.contains("pin_from"), "{why}"),
        Err(other) => panic!("{other:?}"),
        Ok(runtime) => {
            runtime.shutdown();
            panic!("a runtime in the latency profile started with no partition pinned");
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn the_latency_profile_refuses_to_start_where_nothing_can_be_pinned() {
    let started = Runtime::builder(Ledger)
        .memory()
        .profile(Profile::Latency)
        .configure(|cfg| cfg.pin_from = Some(0))
        .start();
    match started {
        Err(RuntimeError::Pin {
            partition: 0,
            core: 0,
            reason,
        }) => assert!(reason.contains("cannot pin"), "{reason}"),
        Err(other) => panic!("{other:?}"),
        Ok(runtime) => {
            runtime.shutdown();
            panic!("a runtime in the latency profile started where nothing can be pinned");
        }
    }
}

#[cfg(target_os = "linux")]
mod pinned {
    use std::sync::{Mutex, MutexGuard};

    use super::*;

    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    fn one_at_a_time() -> MutexGuard<'static, ()> {
        ONE_AT_A_TIME
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The first of the last two processors in a row that this process may
    /// run on, where it may run on one more besides them: the latency
    /// profile leaves a processor for the threads that are not pinned, and
    /// refuses to start where it cannot. `None` where it may not.
    fn two_processors() -> Option<usize> {
        let allowed = zr_io::thread::allowed_cores()?;
        if allowed.len() < 3 {
            return None;
        }
        allowed
            .iter()
            .filter(|core| allowed.contains(core + 1))
            .last()
    }

    /// Where a runtime of the test keeps its partitions.
    enum Kept {
        Memory,
        /// In a directory, written through io_uring or not.
        Dir {
            uring: bool,
        },
    }

    /// Starts a runtime of two partitions in the latency profile, sends it
    /// commands, leaves it without load, sends it more, and returns how
    /// often each partition slept. `None`, said on the output, where this
    /// process may not run on two processors in a row and one more.
    fn latency_run(kept: Kept) -> Option<Vec<Sleeps>> {
        let _one = one_at_a_time();
        let Some(first) = two_processors() else {
            // Not on the gate's machine, which sets the switch, and where
            // nothing of these tests may be skipped.
            assert!(
                std::env::var_os("ZR_EXPECT_URING").is_none(),
                "the process may run on {:?}, and this needs two processors in a row and one more",
                zr_io::thread::allowed_cores()
            );
            println!(
                "skipped: this needs two processors in a row and one more, and the process may \
                 run on {:?}",
                zr_io::thread::allowed_cores()
            );
            return None;
        };
        let builder = Runtime::builder(Ledger)
            .profile(Profile::Latency)
            .configure(|cfg| {
                cfg.partitions = 2;
                cfg.pin_from = Some(first);
            });
        let root = std::env::temp_dir().join(format!("zr-profile-{}", std::process::id()));
        let builder = match kept {
            Kept::Memory => builder.memory(),
            Kept::Dir { uring } => {
                let _ = std::fs::remove_dir_all(&root);
                let options = zr_io::StdOptions {
                    uring,
                    ..zr_io::StdOptions::default()
                };
                builder.dir_with(&root, options)
            }
        };
        let runtime = builder.start().unwrap();
        assert_eq!(runtime.config().profile, Profile::Latency);
        send(&runtime, 64);
        // Without load, the partitions still look at their queues, logs and
        // timers, and do not sleep.
        std::thread::sleep(Duration::from_millis(200));
        send(&runtime, 64);
        let slept = sleeps(&runtime);
        runtime.shutdown();
        let _ = std::fs::remove_dir_all(&root);
        Some(slept)
    }

    #[test]
    fn a_partition_in_the_latency_profile_never_sleeps_in_memory() {
        if let Some(slept) = latency_run(Kept::Memory) {
            assert_eq!(slept, vec![Sleeps::default(); 2]);
        }
    }

    #[test]
    fn a_partition_in_the_latency_profile_never_sleeps_on_a_log_written_through_io_uring() {
        if let Some(slept) = latency_run(Kept::Dir { uring: true }) {
            assert_eq!(slept, vec![Sleeps::default(); 2]);
        }
    }

    #[test]
    fn a_partition_in_the_latency_profile_never_sleeps_on_a_log_written_by_a_helper_thread() {
        if let Some(slept) = latency_run(Kept::Dir { uring: false }) {
            assert_eq!(slept, vec![Sleeps::default(); 2]);
        }
    }

    #[test]
    fn a_partition_in_the_frugal_profile_sleeps_on_the_same_runs() {
        // The runs above, frugal: the partitions sleep, so the counts above
        // count what they should.
        let _one = one_at_a_time();
        let runtime = Runtime::builder(Ledger)
            .memory()
            .partitions(2)
            .start()
            .unwrap();
        send(&runtime, 64);
        std::thread::sleep(Duration::from_millis(200));
        send(&runtime, 64);
        let slept = sleeps(&runtime);
        runtime.shutdown();
        for (partition, slept) in slept.iter().enumerate() {
            assert!(slept.parked > 0, "partition {partition}: {slept:?}");
        }
    }
}
