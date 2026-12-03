//! Times `File::read_at` of a file the page cache holds, a read that is
//! answered whole by its first call, through the files of `StdDir` with and
//! without io_uring.
//!
//! `read_at <dir> [reads]` makes a file of 1 MiB in `dir`, reads it once to
//! have it cached, and then makes `reads` reads (1,000,000 unless given) of
//! each size, at offsets that walk the file. It prints one line per kind of
//! file and size, with the time a read took on average, and removes the
//! file. What the reads cost beside the system call they make is what this
//! is for: the same build run on two commits shows what a change of the
//! read path costs.

use std::hint::black_box;
use std::time::Instant;

use zero_rs_io::{Dir, StdDir, StdOptions};

const FILE: &str = "read-at.bench";
const LEN: usize = 1 << 20;
const SIZES: [usize; 2] = [64, 4096];

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("usage: read_at <dir> [reads]");
        std::process::exit(2);
    };
    let reads: u64 = args.next().map_or(1_000_000, |n| {
        n.parse().unwrap_or_else(|_| {
            eprintln!("reads must be a number");
            std::process::exit(2)
        })
    });
    for uring in [false, true] {
        let opts = StdOptions {
            uring,
            ..StdOptions::default()
        };
        let dir = StdDir::open(&path, opts).expect("the directory opens");
        let kind = if dir.uses_uring() { "uring" } else { "std" };
        if uring && !dir.uses_uring() {
            println!("uring: not available here");
            continue;
        }
        if dir.exists(FILE).expect("the directory lists") {
            dir.remove(FILE).expect("an old file goes");
        }
        let mut file = dir.create(FILE).expect("the file is made");
        let bytes: Vec<u8> = (0..LEN).map(|i| (i * 31 % 251) as u8).collect();
        file.write_at(0, &bytes).expect("the file is written");
        file.sync().expect("the file is synced");
        let mut whole = vec![0u8; LEN];
        assert_eq!(file.read_at(0, &mut whole).expect("a read"), LEN);
        assert_eq!(whole, bytes);
        for size in SIZES {
            let mut buf = vec![0u8; size];
            let span = (LEN - size) as u64;
            let mut offset = 0u64;
            let mut total = 0usize;
            let start = Instant::now();
            for _ in 0..reads {
                total += file
                    .read_at(black_box(offset), black_box(&mut buf))
                    .expect("a read");
                offset = (offset + 4093) % span;
            }
            let took = start.elapsed();
            assert_eq!(total as u64, reads * size as u64);
            black_box(&buf);
            println!(
                "{kind} {size} bytes: {:.1} ns a read, {reads} reads",
                took.as_nanos() as f64 / reads as f64
            );
        }
        drop(file);
        dir.remove(FILE).expect("the file goes");
    }
}
