//! Times `FileSnapshotStore::check`, the read of a snapshot back that comes
//! before the log is released up to it, for snapshots of several sizes.
//!
//! `snapshot_check <dir> [rounds]` saves a snapshot of each size in a store
//! in `dir` (on the files of `StdDir`), and then checks it `rounds` times
//! (10 unless given). It prints one line per size, with the time a check
//! took on average and the rate at which it read, and removes what it made.
//! The file was just written, so the page cache holds it: what this shows
//! is what the check costs the processor, the system calls, the copies and
//! the checksum, and not what a read from the medium would add to it.

use std::sync::Arc;
use std::time::Instant;

use zero_rs_store::FileSnapshotStore;
use zr_core::{Lsn, SnapshotStore};
use zr_io::{Dir, StdDir, StdOptions};

const SIZES: [usize; 4] = [64 << 10, 1 << 20, 16 << 20, 64 << 20];

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("usage: snapshot_check <dir> [rounds]");
        std::process::exit(2);
    };
    let rounds: u32 = args.next().map_or(10, |n| {
        n.parse().unwrap_or_else(|_| {
            eprintln!("rounds must be a number");
            std::process::exit(2)
        })
    });
    let dir: Arc<dyn Dir> =
        StdDir::open(&path, StdOptions::default()).expect("the directory opens");
    let mut store = FileSnapshotStore::open(dir.clone(), 2).expect("the store opens");
    for (i, size) in SIZES.into_iter().enumerate() {
        let lsn = Lsn(i as u64 + 1);
        let bytes: Vec<u8> = (0..size).map(|b| (b * 31 % 251) as u8).collect();
        store.save(lsn, &bytes).expect("the snapshot is saved");
        assert!(
            store.check(lsn).expect("a check"),
            "the snapshot reads back"
        );
        let start = Instant::now();
        for _ in 0..rounds {
            assert!(store.check(lsn).expect("a check"));
        }
        let took = start.elapsed().as_secs_f64() / f64::from(rounds);
        println!(
            "{} KiB: {:.1} us a check, {:.2} GB/s, {rounds} checks",
            size >> 10,
            took * 1e6,
            size as f64 / took / 1e9
        );
    }
    drop(store);
    for name in dir.list().expect("the directory lists") {
        dir.remove(&name).expect("a file goes");
    }
}
