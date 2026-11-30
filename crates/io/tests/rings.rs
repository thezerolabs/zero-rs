//! How many io_uring instances files hold. This is a test binary of its own,
//! so no other test makes rings while it counts them.

#![cfg(target_os = "linux")]

use std::fs;
use std::time::{Duration, Instant};

use zero_rs_io::{Dir, StdDir, StdOptions};

/// The io_uring instances this process holds, as file descriptors.
fn rings() -> usize {
    fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
        .filter(|target| target.to_str() == Some("anon_inode:[io_uring]"))
        .count()
}

#[test]
fn a_file_that_is_only_read_holds_no_ring() {
    let mut path = std::env::temp_dir();
    path.push(format!("zr-rings-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    let dir = StdDir::open(&path, StdOptions::default()).unwrap();
    if !dir.uses_uring() {
        assert!(
            std::env::var_os("ZR_EXPECT_URING").is_none(),
            "io_uring was expected, and is not available"
        );
        fs::remove_dir_all(&path).unwrap();
        return;
    }
    let mut file = dir.create("segment").unwrap();
    file.write_at(0, &[1; 4096]).unwrap();
    file.sync().unwrap();
    drop(file);

    let before = rings();
    let mut readers: Vec<_> = (0..8).map(|_| dir.open("segment").unwrap()).collect();
    for reader in &readers {
        let mut back = [0; 4096];
        assert_eq!(reader.read_at(0, &mut back).unwrap(), 4096);
    }
    assert_eq!(rings(), before, "eight files opened to be read");

    // The first asynchronous write makes one.
    let writer = &mut readers[0];
    writer.begin_write_sync(4096, vec![2; 4096]).unwrap();
    assert_eq!(rings(), before + 1);
    let start = Instant::now();
    let result = loop {
        if let Some((_, result)) = writer.poll_write_sync() {
            break result;
        }
        assert!(start.elapsed() < Duration::from_secs(5), "never done");
        writer.wait_write_sync(Duration::from_millis(1));
    };
    assert!(result.is_ok());
    drop(readers);
    assert_eq!(rings(), before);
    fs::remove_dir_all(&path).unwrap();
}
