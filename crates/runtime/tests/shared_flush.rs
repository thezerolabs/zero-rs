//! The partitions of a runtime whose directory shares full flushes wait,
//! on macOS, for flushes made for all of them, and lose nothing (DX0607).
//! Elsewhere the option is ignored, and every write syncs its own file.

use std::collections::VecDeque;

use zero_rs_runtime::{DirStorage, Outcome, Runtime};
use zr_io::{StdDir, StdOptions};
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};

const THREADS: u64 = 8;
const DEPOSITS: u64 = 200;

#[test]
fn partitions_in_one_directory_share_their_full_flushes_and_count_every_deposit_once() {
    let root = std::env::temp_dir().join(format!("zr-shared-flush-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let options = StdOptions {
        shared_full_flush: true,
        ..StdOptions::default()
    };
    let dir = StdDir::open(&root, options).unwrap();
    let runtime = Runtime::builder(Ledger)
        .partitions(4)
        .storage(DirStorage::new(dir.clone()))
        .start()
        .unwrap();
    let threads: Vec<_> = (0..THREADS)
        .map(|t| {
            let handle = runtime.handle();
            std::thread::spawn(move || {
                let key = format!("account-{t}");
                let mut calls = VecDeque::new();
                let mut seen = 0;
                // Sixteen on their way at a time, so that the partitions
                // write at the same time.
                for _ in 0..DEPOSITS / 16 {
                    for _ in 0..16 {
                        calls.push_back(handle.command(key.clone(), Command::Deposit(1)));
                    }
                    for call in calls.drain(..) {
                        seen += 1;
                        match call.wait() {
                            Outcome::Accepted {
                                reply: Balance(balance),
                                ..
                            } => assert_eq!(balance, seen),
                            other => panic!("a deposit was not accepted: {other:?}"),
                        }
                    }
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    let handle = runtime.handle();
    for t in 0..THREADS {
        match handle.query(format!("account-{t}"), Query::Balance).wait() {
            Outcome::Answer {
                answer: Answer(balance),
                ..
            } => assert_eq!(balance, DEPOSITS / 16 * 16),
            other => panic!("expected an answer, got {other:?}"),
        }
    }
    for p in 0..4 {
        let stats = handle.stats(p).wait().unwrap();
        assert!(!stats.stopped);
        assert_eq!(stats.durable, stats.assigned);
    }
    let stats = dir.stats();
    println!("{stats:?}");
    if cfg!(target_os = "macos") {
        assert!(
            stats.shared_flushes > 0,
            "no full flush was made: {stats:?}"
        );
        assert!(
            stats.shared_flush_waits > stats.shared_flushes,
            "no full flush served more than one write: {stats:?}"
        );
    } else {
        assert_eq!(
            (stats.shared_flushes, stats.shared_flush_waits),
            (0, 0),
            "full flushes are shared on macOS only"
        );
    }
    drop(handle);
    runtime.shutdown();
    std::fs::remove_dir_all(&root).unwrap();
}
