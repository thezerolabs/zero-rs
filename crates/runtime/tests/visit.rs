//! Where the threads of a process are left after a runtime starts with
//! `local_memory`, which moves the starting thread to each partition's
//! processor while that partition is opened. A thread started there with
//! std's own spawn takes the processors of the thread that starts it, so
//! one the application starts while a partition is opened (from its hooks
//! or a sink's factory, say) would be left on that one processor. No thread
//! but a partition's own may be.
//!
//! The tests read the process's threads from `/proc` and pin threads, so
//! they run on Linux only, one at a time, in a test binary of their own.

#![cfg(target_os = "linux")]

use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;

use zero_rs_runtime::{Outcome, Runtime};
use zr_core::{Committed, Lsn, PartitionId, Sink, SinkError};
use zr_testkit::ledger::{Command, Ledger};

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

/// The processors the calling thread may run on.
fn allowed_here() -> Vec<usize> {
    let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
    let list = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .unwrap();
    parse_list(list)
}

/// A thread of this process: its name, its id and the processors it may run
/// on.
type Thread = (String, u32, Vec<usize>);

/// Every thread of this process.
fn threads() -> Vec<Thread> {
    let mut found = Vec::new();
    for task in std::fs::read_dir("/proc/self/task").unwrap() {
        let task = task.unwrap().path();
        // A thread that ended since the directory was read has no files.
        let (Ok(comm), Ok(status)) = (
            std::fs::read_to_string(task.join("comm")),
            std::fs::read_to_string(task.join("status")),
        ) else {
            continue;
        };
        let Some(list) = status
            .lines()
            .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        else {
            continue;
        };
        let id = task.file_name().unwrap().to_str().unwrap().parse().unwrap();
        found.push((comm.trim().to_string(), id, parse_list(list)));
    }
    found.sort();
    found
}

/// The threads the application starts with std's own spawn, each waiting
/// until the test lets it go.
#[derive(Clone, Default)]
struct Started(Arc<Mutex<Vec<Waiting>>>);

/// A thread the application started, and what lets it go.
type Waiting = (Sender<()>, JoinHandle<()>);

impl Started {
    fn spawn(&self, name: String) {
        let (go, wait) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name(name)
            .spawn(move || {
                let _ = wait.recv();
            })
            .unwrap();
        self.0.lock().unwrap().push((go, thread));
    }

    /// Lets every thread go, and waits for it to end.
    fn end(&self) {
        let started = std::mem::take(&mut *self.0.lock().unwrap());
        for (go, thread) in started {
            drop(go);
            thread.join().unwrap();
        }
    }
}

/// A sink that keeps nothing.
struct Nothing;

impl Sink for Nothing {
    fn name(&self) -> &str {
        "nothing"
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(Lsn::ZERO)
    }

    fn deliver(&mut self, _batch: &[Committed<'_>]) -> Result<(), SinkError> {
        Ok(())
    }
}

/// Starts a runtime of two partitions on `cores` with `local_memory`, whose
/// hooks and sink factory each start a thread for every partition, on a
/// directory written with io_uring or without; sends some commands; and
/// returns the threads of the process that may run on one of the
/// partitions' processors alone, other than the partitions' own (and the
/// system's workers for a partition's own ring), with every thread.
fn left_on_a_partitions_processor(uring: bool) -> Option<(Vec<Thread>, Vec<Thread>)> {
    let allowed = allowed_here();
    if allowed.len() < 3 {
        println!("skipped: this needs three processors, and there is {allowed:?}");
        return None;
    }
    // The last two processors, which must follow one another.
    let first = allowed[allowed.len() - 2];
    let cores = [first, first + 1];
    if !allowed.contains(&cores[1]) {
        println!("skipped: this needs two processors in a row, and there is {allowed:?}");
        return None;
    }
    let root = std::env::temp_dir().join(format!(
        "zr-visit-{}-{}",
        if uring { "uring" } else { "threads" },
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let options = zr_io::StdOptions {
        uring,
        ..zr_io::StdOptions::default()
    };
    let storage = zero_rs_runtime::DirStorage::open_with(&root, options).unwrap();
    // The tests run one at a time, but a thread of the one before may not
    // be gone from the process's list yet (a partition's, or the system's
    // worker for its ring, which runs where the partition did): only the
    // threads started from here on are this test's.
    let earlier: Vec<u32> = threads().into_iter().map(|(_, id, _)| id).collect();
    let started = Started::default();
    let (from_hooks, from_sinks) = (started.clone(), started.clone());
    let runtime = Runtime::builder(Ledger)
        .storage(storage)
        .hooks(move |partition| from_hooks.spawn(format!("app-hooks-{partition}")))
        .sink(move |partition| {
            from_sinks.spawn(format!("app-sink-{partition}"));
            Box::new(Nothing)
        })
        .configure(|cfg| {
            cfg.partitions = 2;
            cfg.pin_from = Some(first);
            cfg.local_memory = true;
        })
        .start()
        .unwrap();
    let health = runtime.health();
    // Before Linux 5.14 the system cannot touch memory for the process.
    let untouched = health
        .refused
        .iter()
        .find(|(setting, why)| *setting == "local_memory" && why.contains("not all touched"));
    if let Some((_, why)) = untouched {
        println!("skipped: {why}");
        runtime.shutdown();
        started.end();
        let _ = std::fs::remove_dir_all(&root);
        return None;
    }
    assert!(
        !health
            .refused
            .iter()
            .any(|(name, _)| *name == "local_memory"),
        "{health:?}"
    );
    let handle = runtime.handle();
    for at in 0..32 {
        let memo = Command::Memo(vec![7; 4000]);
        match handle.command(format!("account-{at}"), memo).wait() {
            Outcome::Accepted { .. } => {}
            other => panic!("a memo was not accepted: {other:?}"),
        }
    }
    let all = threads();
    runtime.shutdown();
    started.end();
    let _ = std::fs::remove_dir_all(&root);
    // The partitions' own threads, and the workers the system starts for
    // the rings they submit to, named after the thread they work for.
    let own: Vec<String> = all
        .iter()
        .filter(|(name, ..)| name.starts_with("zr-part-"))
        .map(|(_, id, _)| format!("iou-wrk-{id}"))
        .collect();
    let left = all
        .iter()
        .filter(|(name, id, list)| {
            !earlier.contains(id)
                && list.len() == 1
                && cores.contains(&list[0])
                && !name.starts_with("zr-part-")
                && !own.contains(name)
        })
        .cloned()
        .collect();
    Some((left, all))
}

#[test]
fn no_thread_but_a_partitions_own_is_left_on_its_processor_with_io_uring() {
    let _one = one_at_a_time();
    if let Some((left, all)) = left_on_a_partitions_processor(true) {
        assert!(
            left.is_empty(),
            "left on a partition's processor alone (name, id, processors): {left:?}; every \
             thread: {all:?}"
        );
    }
}

#[test]
fn no_thread_but_a_partitions_own_is_left_on_its_processor_without_io_uring() {
    let _one = one_at_a_time();
    if let Some((left, all)) = left_on_a_partitions_processor(false) {
        assert!(
            left.is_empty(),
            "left on a partition's processor alone (name, id, processors): {left:?}; every \
             thread: {all:?}"
        );
    }
}
