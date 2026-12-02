//! Where the threads of a runtime run: a partition is pinned to the
//! processor it is given, and only to one the process may run on, or the
//! runtime does not start.
//!
//! Linux only, where threads can be pinned. The tests read the process's
//! threads from `/proc` and pin threads, so they run one at a time, in a
//! test binary of their own.
#![cfg(target_os = "linux")]

use std::sync::{Mutex, MutexGuard};

use zero_rs_runtime::Runtime;
use zr_testkit::ledger::Ledger;

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn one_at_a_time() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A list of processors as `/proc` writes it, such as `0-3,8`.
fn parse_list(text: &str) -> Vec<usize> {
    let mut cores = Vec::new();
    for part in text.trim().split(',').filter(|part| !part.is_empty()) {
        match part.split_once('-') {
            Some((from, to)) => {
                cores.extend(from.parse::<usize>().unwrap()..=to.parse::<usize>().unwrap())
            }
            None => cores.push(part.parse().unwrap()),
        }
    }
    cores
}

/// The processors a thread may run on, from its `status` file.
fn allowed_in(status: &str) -> Vec<usize> {
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .expect("a thread's status names the processors it may run on");
    parse_list(line)
}

/// The processors the calling thread may run on.
fn allowed_here() -> Vec<usize> {
    allowed_in(&std::fs::read_to_string("/proc/thread-self/status").unwrap())
}

/// The threads of this process named `name`, each with its id and the
/// processors it may run on.
fn threads_named(name: &str) -> Vec<(u32, Vec<usize>)> {
    let mut found = Vec::new();
    for task in std::fs::read_dir("/proc/self/task").unwrap() {
        let task = task.unwrap().path();
        // A thread that ended since the directory was read has no files.
        let Ok(comm) = std::fs::read_to_string(task.join("comm")) else {
            continue;
        };
        if comm.trim() != name {
            continue;
        }
        let Ok(status) = std::fs::read_to_string(task.join("status")) else {
            continue;
        };
        let id = task.file_name().unwrap().to_str().unwrap().parse().unwrap();
        found.push((id, allowed_in(&status)));
    }
    found.sort();
    found
}

#[test]
fn a_runtime_pinned_to_a_processor_the_machine_does_not_have_refuses_to_start() {
    let _one = one_at_a_time();
    // Within the size of the system's set of processors, and on no machine
    // this runs on.
    let core = 1000;
    let started = Runtime::builder(Ledger)
        .memory()
        .configure(|cfg| cfg.pin_from = Some(core))
        .start();
    match started {
        Ok(runtime) => {
            let partition = threads_named("zr-part-0");
            runtime.shutdown();
            panic!("the runtime started, its partition's thread and processors {partition:?}");
        }
        Err(error) => {
            let text = error.to_string();
            assert!(text.contains(&core.to_string()), "{text}");
        }
    }
}

#[test]
fn a_runtime_started_on_a_thread_kept_to_one_processor_pins_no_partition_to_another() {
    let _one = one_at_a_time();
    let allowed = allowed_here();
    if allowed.len() < 2 {
        println!("skipped: this needs two processors, and there is {allowed:?}");
        return;
    }
    let (mine, other) = (allowed[0], allowed[1]);
    let outcome = std::thread::spawn(move || {
        // The thread that starts the runtime may run on one processor
        // only, as every thread of a process started under `taskset -c`
        // with that processor may.
        assert!(zr_io::thread::pin_to_core(mine));
        assert_eq!(allowed_here(), vec![mine]);
        let started = Runtime::builder(Ledger)
            .memory()
            .configure(|cfg| cfg.pin_from = Some(other))
            .start();
        match started {
            Ok(runtime) => {
                let partition = threads_named("zr-part-0");
                runtime.shutdown();
                Err(format!(
                    "the runtime started on processor {mine} alone, its partition's thread \
                     and processors {partition:?}"
                ))
            }
            Err(error) => Ok(error.to_string()),
        }
    })
    .join()
    .unwrap();
    let text = outcome.unwrap();
    assert!(text.contains(&other.to_string()), "{text}");
}
