//! A directory prepares its files on one thread of its own, which lives as
//! long as the directory (D202). Its own test binary, so that no other test's
//! threads are counted.

#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::fs;
use std::time::{Duration, Instant};

use zero_rs_io::{Dir, Pending, StdDir, StdOptions};

/// The threads of this process named `zr-prepare`.
fn preparers() -> BTreeSet<u64> {
    fs::read_dir("/proc/self/task")
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let comm = fs::read_to_string(entry.path().join("comm")).ok()?;
            let tid = entry.file_name().to_str()?.parse().ok()?;
            (comm.trim_end() == "zr-prepare").then_some(tid)
        })
        .collect()
}

fn prepare(dir: &StdDir, name: &str) {
    let mut pending: Box<dyn Pending> = dir.begin_prepare(name, 64 << 10);
    let start = Instant::now();
    loop {
        if let Some(result) = pending.poll() {
            result.unwrap();
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{name} took too long"
        );
        pending.wait(Duration::from_millis(10));
    }
}

#[test]
fn one_thread_prepares_a_directorys_files_and_ends_with_it() {
    let mut path = std::env::temp_dir();
    path.push(format!("zr-preparer-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    let dir = StdDir::open(&path, StdOptions::default()).unwrap();
    assert!(preparers().is_empty(), "no thread before the first file");

    prepare(&dir, "a");
    let first = preparers();
    prepare(&dir, "b");
    prepare(&dir, "c");
    let after = preparers();
    assert!(
        first.len() == 1 && first == after,
        "one thread for every file: {first:?} after the first, {after:?} after the third"
    );
    for name in ["a", "b", "c"] {
        assert_eq!(fs::metadata(path.join(name)).unwrap().len(), 64 << 10);
    }

    drop(dir);
    let start = Instant::now();
    while !preparers().is_empty() && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        preparers().is_empty(),
        "the thread outlived its directory: {:?}",
        preparers()
    );
    fs::remove_dir_all(&path).unwrap();
}
