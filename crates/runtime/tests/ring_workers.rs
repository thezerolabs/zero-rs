//! The threads the kernel runs a partition's log on. The log writes through
//! an io_uring, whose data syncs the kernel runs on threads of its own,
//! named `iou-wrk-` and the id of the thread that made the ring. In the
//! latency profile they keep off the processor of the partition: its thread
//! never sleeps there, and a sync waiting behind it waits for the
//! scheduler.

#![cfg(target_os = "linux")]

use std::time::Duration;

use zero_rs_runtime::{Outcome, Profile, Runtime};
use zr_io::thread::CoreSet;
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

#[test]
fn the_kernel_threads_that_sync_a_partitions_log_in_the_latency_profile_keep_off_its_processor() {
    let Some(here) = zr_io::thread::allowed_cores().filter(|here| here.len() >= 2) else {
        println!(
            "skipped: this needs two processors, one for the partition and one left over, and \
             the process may run on {:?}",
            zr_io::thread::allowed_cores()
        );
        return;
    };
    let core = here.iter().last().expect("two processors");
    let root = std::env::temp_dir().join(format!("zr-ring-workers-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let options = zr_io::StdOptions {
        uring: true,
        ..zr_io::StdOptions::default()
    };
    let runtime = Runtime::builder(Ledger)
        .profile(Profile::Latency)
        .configure(|cfg| {
            cfg.partitions = 1;
            cfg.pin_from = Some(core);
        })
        .dir_with(&root, options)
        .start()
        .unwrap();
    send(&runtime, 32);
    // Read while the runtime runs: the kernel lets an idle worker go after
    // a while.
    let workers = workers_of_partitions();
    runtime.shutdown();
    let _ = std::fs::remove_dir_all(&root);
    if workers.is_empty() {
        println!(
            "skipped: no kernel thread of a partition's ring was seen; this system may not let \
             the process make an io_uring"
        );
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
