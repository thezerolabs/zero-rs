//! What a log leaves going when it is dropped.
//!
//! The segment after the one being written is prepared away from the
//! writer's thread: a file of zeros, created, written and synced. That work
//! goes on whether or not anyone waits for it. A log that was dropped has
//! left its directory: nothing of it creates or writes a file there
//! afterwards, so that whoever dropped it can open the log again, or remove
//! the directory, at once.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zr_io::{Dir, StdDir, StdOptions};

use zero_rs_wal::{Wal, WalConfig};

/// Large enough that preparing a segment takes far longer than dropping a
/// log does.
const SEGMENT: u64 = 16 << 20;

/// The files of `root` and their lengths, in the order of their names.
fn listing(root: &Path) -> Vec<(String, u64)> {
    let mut files: Vec<(String, u64)> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let len = entry.metadata().map_or(0, |m| m.len());
            (entry.file_name().to_string_lossy().into_owned(), len)
        })
        .collect();
    files.sort();
    files
}

#[test]
fn a_log_that_was_dropped_creates_and_writes_no_file_in_its_directory_afterwards() {
    let root = std::env::temp_dir().join(format!("zr-wal-dropped-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dir = StdDir::open(&root, StdOptions::default()).unwrap();
    let cfg = WalConfig {
        segment_size: SEGMENT,
        ..WalConfig::default()
    };
    let mut changed = Vec::new();
    for round in 0..3 {
        // The open starts the preparation of the next segment, and the log
        // is dropped while it goes on.
        let wal = Wal::open(dir.clone() as Arc<dyn Dir>, cfg.clone()).unwrap();
        drop(wal);
        let left = listing(&root);
        let until = Instant::now() + Duration::from_millis(250);
        while Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
            let now = listing(&root);
            if now != left {
                changed.push(format!("round {round}: {left:?} became {now:?}"));
                break;
            }
        }
    }
    // Whatever was still going on has ended before the directory goes.
    drop(dir);
    for _ in 0..200 {
        if std::fs::remove_dir_all(&root).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        changed.is_empty(),
        "the directory changed after the log was dropped: {changed:?}"
    );
}
