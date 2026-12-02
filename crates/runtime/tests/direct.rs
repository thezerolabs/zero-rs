//! Writes past the page cache in the latency profile. A runtime in that
//! profile asks its storage, as it starts, to write the partitions' logs
//! past the page cache, each write its own sync. Where the storage or its
//! file system cannot, found by trying, its health names `direct_io` with
//! why, and the logs write through the page cache.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use zero_rs_runtime::{DirStorage, Outcome, Profile, Runtime};
use zr_io::{StdDir, StdOptions, StdStats};
use zr_testkit::ledger::{Command, Ledger};

/// The longest any one answer is waited for.
const ANSWER: Duration = Duration::from_secs(10);

/// Sends `count` commands, one after the other, each waited for.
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

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Runs one runtime at a time: one in the latency profile takes a whole
/// processor while it runs.
fn one_at_a_time() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Where the runs of these tests may pin their one partition: the last
/// processor this process may run on, where it may run on one more, for the
/// threads that are not pinned. `None`, said on the output, where it may
/// not.
fn last_processor() -> Option<usize> {
    let Some(here) = zr_io::thread::allowed_cores().filter(|here| here.len() >= 2) else {
        println!(
            "skipped: this needs two processors, one for the partition and one left over, and \
             the process may run on {:?}",
            zr_io::thread::allowed_cores()
        );
        return None;
    };
    here.iter().last()
}

/// A new directory for a run, under `base`.
fn fresh(base: &Path, tag: &str) -> PathBuf {
    let root = base.join(format!("zr-direct-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    root
}

/// What a run did: the counts of its directory's files, the settings its
/// health names as refused, and the names it left at the top of its
/// directory.
struct Ran {
    stats: StdStats,
    refused: Vec<(&'static str, String)>,
    left: Vec<String>,
}

impl Ran {
    /// Why `direct_io` was refused, if it was.
    fn direct_refused(&self) -> Option<&str> {
        self.refused
            .iter()
            .find(|(setting, _)| *setting == "direct_io")
            .map(|(_, why)| why.as_str())
    }
}

/// Starts a runtime of one partition in `profile`, pinned to `core`, its
/// log in a directory at `root` written through io_uring, with the settings
/// `configure` changes; sends it commands; and says what it did.
fn run(
    profile: Profile,
    core: usize,
    root: &Path,
    configure: impl FnOnce(&mut zero_rs_runtime::RuntimeConfig),
) -> Ran {
    let _one = one_at_a_time();
    let options = StdOptions {
        uring: true,
        ..StdOptions::default()
    };
    let dir = StdDir::open(root, options).unwrap();
    let runtime = Runtime::builder(Ledger)
        .profile(profile)
        .configure(|cfg| {
            cfg.partitions = 1;
            cfg.pin_from = Some(core);
            configure(cfg);
        })
        .storage(DirStorage::new(dir.clone()))
        .start()
        .unwrap();
    send(&runtime, 32);
    let refused = runtime.health().refused;
    runtime.shutdown();
    let stats = dir.stats();
    drop(dir);
    let mut left: Vec<String> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    let _ = std::fs::remove_dir_all(root);
    Ran {
        stats,
        refused,
        left,
    }
}

/// That a run left nothing a direct write was tried with at the top of its
/// directory: no hidden file.
fn only_its_own(ran: &Ran) {
    assert!(
        ran.left.iter().all(|name| !name.starts_with('.')),
        "{:?}",
        ran.left
    );
}

#[test]
fn a_runtime_in_the_latency_profile_writes_its_log_past_the_page_cache_where_its_file_system_allows_it()
 {
    let Some(core) = last_processor() else {
        return;
    };
    let root = fresh(Path::new(env!("CARGO_TARGET_TMPDIR")), "latency");
    let ran = run(Profile::Latency, core, &root, |_| {});
    match ran.direct_refused() {
        Some(why) => {
            println!("direct_io was refused: {why}");
            assert!(!why.is_empty());
            assert_eq!(ran.stats.direct_writes, 0, "{:?}", ran.stats);
        }
        None => assert!(ran.stats.direct_writes > 0, "{:?}", ran.stats),
    }
    only_its_own(&ran);
}

#[test]
fn a_runtime_in_the_latency_profile_names_direct_io_in_its_health_on_a_file_system_that_says_nothing_of_direct_writes()
 {
    // tmpfs, which does not say how a direct write must be aligned.
    let shm = Path::new("/dev/shm");
    if !shm.is_dir() {
        println!("skipped: there is no /dev/shm here");
        return;
    }
    let Some(core) = last_processor() else {
        return;
    };
    let root = fresh(shm, "tmpfs");
    let ran = run(Profile::Latency, core, &root, |_| {});
    let why = ran.direct_refused();
    assert!(why.is_some_and(|why| !why.is_empty()), "{:?}", ran.refused);
    assert_eq!(ran.stats.direct_writes, 0, "{:?}", ran.stats);
    only_its_own(&ran);
}

#[test]
fn a_runtime_in_the_latency_profile_writes_each_batch_past_the_page_cache_from_where_it_was_built()
{
    let Some(core) = last_processor() else {
        return;
    };
    let root = fresh(Path::new(env!("CARGO_TARGET_TMPDIR")), "in-place");
    let ran = run(Profile::Latency, core, &root, |_| {});
    if let Some(why) = ran.direct_refused() {
        println!("skipped: direct_io was refused: {why}");
        return;
    }
    assert!(ran.stats.direct_writes > 0, "{:?}", ran.stats);
    assert_eq!(ran.stats.direct_staged, 0, "copied first: {:?}", ran.stats);
}

#[test]
fn a_runtime_in_the_latency_profile_with_direct_io_off_writes_its_log_through_the_page_cache() {
    let Some(core) = last_processor() else {
        return;
    };
    let root = fresh(Path::new(env!("CARGO_TARGET_TMPDIR")), "latency-off");
    let ran = run(Profile::Latency, core, &root, |cfg| cfg.direct_io = false);
    assert_eq!(ran.direct_refused(), None, "{:?}", ran.refused);
    assert_eq!(ran.stats.direct_writes, 0, "{:?}", ran.stats);
    assert!(ran.stats.paired_writes > 0, "{:?}", ran.stats);
}

#[test]
fn a_runtime_in_the_frugal_profile_asked_for_direct_io_writes_its_log_past_the_page_cache_where_it_can()
 {
    let Some(core) = last_processor() else {
        return;
    };
    let root = fresh(Path::new(env!("CARGO_TARGET_TMPDIR")), "frugal-on");
    let ran = run(Profile::Frugal, core, &root, |cfg| cfg.direct_io = true);
    match ran.direct_refused() {
        Some(why) => {
            println!("direct_io was refused: {why}");
            assert_eq!(ran.stats.direct_writes, 0, "{:?}", ran.stats);
        }
        None => assert!(ran.stats.direct_writes > 0, "{:?}", ran.stats),
    }
    only_its_own(&ran);
}

#[test]
fn a_runtime_in_the_frugal_profile_writes_its_log_through_the_page_cache() {
    let Some(core) = last_processor() else {
        return;
    };
    let root = fresh(Path::new(env!("CARGO_TARGET_TMPDIR")), "frugal");
    let ran = run(Profile::Frugal, core, &root, |_| {});
    assert_eq!(ran.direct_refused(), None, "{:?}", ran.refused);
    assert_eq!(ran.stats.direct_writes, 0, "{:?}", ran.stats);
}
