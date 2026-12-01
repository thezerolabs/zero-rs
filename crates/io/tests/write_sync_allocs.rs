//! A file's helper thread, which does its asynchronous write-and-syncs where
//! io_uring is not used, as on macOS, allocates nothing for a write once it
//! has started (D489).
//!
//! The allocator counts every thread's allocations, so this file holds one
//! test: another running beside it would be counted too.

use std::time::{Duration, Instant};

use zero_rs_io::{Dir, File, StdDir, StdOptions, SyncMode};
use zr_base::alloc::Counting;

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// Writes `buf` at `offset`, waits for its sync, and gives the buffer back.
fn write_sync(file: &mut dyn File, offset: u64, buf: Vec<u8>) -> Vec<u8> {
    file.begin_write_sync(offset, buf).unwrap();
    let start = Instant::now();
    loop {
        if let Some((buf, result)) = file.poll_write_sync() {
            result.unwrap();
            return buf;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "the write took too long"
        );
        // The helper unparks the thread that began the write.
        std::thread::park_timeout(Duration::from_millis(10));
    }
}

#[test]
fn a_write_and_sync_on_the_helper_thread_allocates_nothing_once_warm() {
    const WARM: u64 = 64;
    const WRITES: u64 = 1_000;
    let mut root = std::env::temp_dir();
    root.push(format!("zr-io-write-sync-allocs-{}", std::process::id()));
    let options = StdOptions {
        sync: SyncMode::Os,
        uring: false,
        ..StdOptions::default()
    };
    let dir = StdDir::open(&root, options).unwrap();
    let mut file = dir.create("log").unwrap();
    let mut buf = vec![7u8; 512];
    // The first write starts the helper thread.
    for i in 0..WARM {
        buf = write_sync(&mut *file, i * 512, buf);
    }
    ALLOCATOR.start();
    for i in WARM..WARM + WRITES {
        buf = write_sync(&mut *file, i * 512, buf);
    }
    let made = ALLOCATOR.stop();
    drop(file);
    drop(dir);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(made, 0, "{made} allocations for {WRITES} writes");
}
