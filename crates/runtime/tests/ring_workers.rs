//! The threads the kernel runs a partition's log on. The log writes through
//! an io_uring, whose data syncs the kernel runs on threads of its own,
//! named `iou-wrk-` and the id of the thread that made the ring. In the
//! latency profile they keep off the processor of the partition: its thread
//! never sleeps there, and a sync waiting behind it waits for the
//! scheduler.

#![cfg(target_os = "linux")]

use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use zero_rs_runtime::{DirStorage, Outcome, Profile, Runtime};
use zr_io::thread::CoreSet;
use zr_io::{StdDir, StdOptions, StdStats};
use zr_testkit::ledger::{Command, Ledger};

/// The longest any one answer is waited for.
const ANSWER: Duration = Duration::from_secs(10);

/// Sends `count` commands, one after the other, each waited for, so that
/// each is a write and a sync of its own.
fn send(runtime: &Runtime<Ledger>, count: usize) {
    let handle = runtime.handle();
    for k in 0..count {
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

/// Each thread of this process, by id, with its name.
fn threads() -> Vec<(u32, String)> {
    let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
        return Vec::new();
    };
    tasks
        .flatten()
        .filter_map(|task| {
            let id = task.file_name().to_str()?.parse().ok()?;
            let name = std::fs::read_to_string(task.path().join("comm")).ok()?;
            Some((id, name.trim_end().to_string()))
        })
        .collect()
}

/// The processors thread `id` of this process may run on.
fn allowed(id: u32) -> Option<CoreSet> {
    let status = std::fs::read_to_string(format!("/proc/self/task/{id}/status")).ok()?;
    let list = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))?;
    processors(list.trim())
}

/// A list of processors as the system writes one: `0-3,8,10-11`.
fn processors(list: &str) -> Option<CoreSet> {
    let mut set = CoreSet::default();
    for part in list.split(',').filter(|part| !part.is_empty()) {
        let (from, to): (usize, usize) = match part.split_once('-') {
            Some((from, to)) => (from.parse().ok()?, to.parse().ok()?),
            None => {
                let one = part.parse().ok()?;
                (one, one)
            }
        };
        for core in from..=to {
            set.insert(core);
        }
    }
    Some(set)
}

/// The kernel's threads that work for the rings of the partitions' threads:
/// for each, its name and the processors it may run on.
fn workers_of_partitions() -> Vec<(String, CoreSet)> {
    let all = threads();
    let partitions: Vec<u32> = all
        .iter()
        .filter(|(_, name)| name.starts_with("zr-part-"))
        .map(|(id, _)| *id)
        .collect();
    all.iter()
        .filter(|(_, name)| {
            partitions
                .iter()
                .any(|partition| *name == format!("iou-wrk-{partition}"))
        })
        .filter_map(|(id, name)| Some((name.clone(), allowed(*id)?)))
        .collect()
}

/// Where the runs of these tests may pin their one partition: the last
/// processor this process may run on, where it may run on one more, for the
/// threads that are not pinned. `None`, said on the output, where it may
/// not; that fails where io_uring is expected, on the gate's machine.
fn last_processor() -> Option<usize> {
    let Some(here) = zr_io::thread::allowed_cores().filter(|here| here.len() >= 2) else {
        assert!(
            !expected(),
            "the process may run on {:?}, and this needs two processors",
            zr_io::thread::allowed_cores()
        );
        println!(
            "skipped: this needs two processors, one for the partition and one left over, and \
             the process may run on {:?}",
            zr_io::thread::allowed_cores()
        );
        return None;
    };
    here.iter().last()
}

/// Starts a runtime of one partition in `profile`, pinned to `core`, its
/// log in a directory written through io_uring; sends it commands; and
/// returns the kernel threads of the partition's rings, read while it ran,
/// and what the directory's files did. `None`, said on the output, where
/// the log was not written through io_uring.
fn run(profile: Profile, core: usize) -> Option<(Vec<(String, CoreSet)>, StdStats)> {
    let _one = one_at_a_time();
    let root = std::env::temp_dir().join(format!("zr-ring-workers-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let options = StdOptions {
        uring: true,
        ..StdOptions::default()
    };
    let dir = StdDir::open(&root, options).unwrap();
    let runtime = Runtime::builder(Ledger)
        .profile(profile)
        .configure(|cfg| {
            cfg.partitions = 1;
            cfg.pin_from = Some(core);
            // Each write linked to its sync, which the kernel's threads were
            // seen to run: not a write that is its own sync.
            cfg.direct_io = false;
        })
        .storage(DirStorage::new(dir.clone()))
        .start()
        .unwrap();
    // Read while the runtime runs: the kernel lets an idle worker go after
    // a while. Sent again, a few times, where none was seen.
    let mut workers = Vec::new();
    for _ in 0..4 {
        send(&runtime, 32);
        workers = workers_of_partitions();
        if !workers.is_empty() {
            break;
        }
    }
    runtime.shutdown();
    let stats = dir.stats();
    drop(dir);
    let _ = std::fs::remove_dir_all(&root);
    if stats.paired_writes == 0 {
        assert!(
            !expected(),
            "the log was not written through io_uring, which was expected: {stats:?}"
        );
        println!(
            "skipped: the log was not written through io_uring, which this system may not let \
             the process use: {stats:?}"
        );
        return None;
    }
    Some((workers, stats))
}

/// Whether this is a machine where io_uring must be used, and these tests
/// may skip nothing for want of it: one where `ZR_EXPECT_URING` is set, as
/// the gate sets it.
fn expected() -> bool {
    std::env::var_os("ZR_EXPECT_URING").is_some()
}

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Runs one runtime at a time: one in the latency profile takes a whole
/// processor while it runs.
fn one_at_a_time() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn the_kernel_threads_that_sync_a_partitions_log_in_the_latency_profile_keep_off_its_processor() {
    let Some(core) = last_processor() else {
        return;
    };
    let Some((workers, stats)) = run(Profile::Latency, core) else {
        return;
    };
    assert!(stats.ring_workers_kept > 0, "{stats:?}");
    assert_eq!(stats.ring_workers_refused, 0, "{stats:?}");
    // A sync on a ring is run on a kernel thread of the ring's: where the
    // log went through io_uring and none was seen, there is nothing below
    // to check.
    if workers.is_empty() {
        assert!(
            !expected(),
            "no kernel thread of the partition's ring was seen while it ran: {stats:?}"
        );
        println!("skipped: no kernel thread of the partition's ring was seen while it ran");
        return;
    }
    for (name, allowed) in &workers {
        assert!(!allowed.is_empty(), "{name} may run nowhere");
        assert!(
            !allowed.contains(core),
            "{name} may run on {allowed}, which holds {core}, the partition's processor"
        );
    }
}

#[test]
fn a_partitions_ring_in_the_frugal_profile_leaves_its_kernel_threads_where_the_kernel_puts_them() {
    let Some(core) = last_processor() else {
        return;
    };
    let Some((_, stats)) = run(Profile::Frugal, core) else {
        return;
    };
    assert_eq!(
        (stats.ring_workers_kept, stats.ring_workers_refused),
        (0, 0),
        "{stats:?}"
    );
}
