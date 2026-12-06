//! The log on a real directory asked to write past the page cache: where
//! the file system says how, every append goes to the device as one write
//! that is its own sync, and reads back; where it says nothing, the log
//! writes through the page cache as it does when not asked (D404).

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zr_base::Rng;
use zr_core::{Log, Lsn, Records};
use zr_io::{Dir, StdDir, StdOptions};

use zero_rs_wal::{Wal, WalConfig};

fn batch(payloads: &[Vec<u8>]) -> Records {
    let mut r = Records::new();
    for p in payloads {
        r.push(p);
    }
    r
}

fn random_batch(rng: &mut Rng) -> Vec<Vec<u8>> {
    let n = rng.range(1, 6) as usize;
    (0..n)
        .map(|_| {
            let mut p = vec![0u8; rng.below(600) as usize];
            rng.fill(&mut p);
            p
        })
        .collect()
}

/// A directory of its own under `base`, asked to write past the page cache,
/// or `None` where io_uring cannot be used here.
fn open_dir(base: &Path, tag: &str) -> Option<(PathBuf, Arc<StdDir>)> {
    let root = base.join(format!("zr-wal-direct-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let opts = StdOptions {
        direct_io: true,
        ..StdOptions::default()
    };
    let dir = StdDir::open(&root, opts).unwrap();
    if !dir.uses_uring() {
        std::fs::remove_dir_all(&root).unwrap();
        return None;
    }
    Some((root, dir))
}

/// Appends `batches` random batches, each waited for in the log, and
/// returns what they hold.
fn append_all(wal: &mut Wal, rng: &mut Rng, batches: usize) -> Vec<Vec<u8>> {
    let mut model = Vec::new();
    for _ in 0..batches {
        let b = random_batch(rng);
        wal.begin_append(&batch(&b)).unwrap();
        let start = Instant::now();
        let result = loop {
            wal.wait_append(Duration::from_secs(10));
            if let Some(result) = wal.poll_append() {
                break result;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "never done");
        };
        result.unwrap();
        // Nothing but the log can wake this thread, so a wait that slept
        // through the write's end would have taken its ten seconds.
        let waited = start.elapsed();
        assert!(waited < Duration::from_secs(5), "waited {waited:?}");
        model.extend(b);
    }
    model
}

/// Checks that the log holds exactly `model`.
fn assert_holds(wal: &mut Wal, model: &[Vec<u8>]) {
    assert_eq!(wal.last(), Lsn(model.len() as u64));
    let mut got = Vec::new();
    wal.replay(Lsn(1), &mut |_, p| {
        got.push(p.to_vec());
        Ok(())
    })
    .unwrap();
    assert!(got == model, "the log does not hold what was appended");
}

#[test]
fn a_log_asked_to_write_past_the_page_cache_does_so_with_every_append_where_it_can() {
    let Some((root, dir)) = open_dir(&std::env::temp_dir(), "every") else {
        return;
    };
    let cfg = WalConfig {
        segment_size: 128 * 1024,
        ..WalConfig::default()
    };
    let mut wal = Wal::open(dir.clone() as Arc<dyn Dir>, cfg.clone()).unwrap();
    let mut rng = Rng::new(11);
    let mut model = append_all(&mut wal, &mut rng, 300);
    assert!(wal.segments() > 2, "the test must cross segments");
    assert_holds(&mut wal, &model);
    drop(wal);
    // Opened again, it carries on where the last batch's padding ends.
    let mut wal = Wal::open(dir.clone() as Arc<dyn Dir>, cfg).unwrap();
    assert_holds(&mut wal, &model);
    model.extend(append_all(&mut wal, &mut rng, 50));
    assert_holds(&mut wal, &model);
    drop(wal);
    let stats = dir.stats();
    println!("{stats:?}");
    if stats.direct_refused == 0 {
        assert_eq!(stats.direct_writes, 350, "one direct write per append");
        assert_eq!(stats.paired_writes, 0);
    } else {
        assert_eq!(stats.direct_writes, 0);
        assert_eq!(stats.paired_writes, 350);
    }
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_log_on_a_file_system_that_says_nothing_of_direct_writes_writes_through_the_page_cache() {
    // tmpfs takes files opened for direct writes, but says nothing of
    // their alignment.
    let shm = Path::new("/dev/shm");
    if !shm.is_dir() {
        return;
    }
    let Some((root, dir)) = open_dir(shm, "cache") else {
        return;
    };
    let cfg = WalConfig {
        segment_size: 256 * 1024,
        ..WalConfig::default()
    };
    let mut wal = Wal::open(dir.clone() as Arc<dyn Dir>, cfg.clone()).unwrap();
    let mut rng = Rng::new(12);
    let model = append_all(&mut wal, &mut rng, 60);
    drop(wal);
    let mut wal = Wal::open(dir.clone() as Arc<dyn Dir>, cfg).unwrap();
    assert_holds(&mut wal, &model);
    drop(wal);
    let stats = dir.stats();
    println!("{stats:?}");
    assert!(stats.direct_refused > 0, "tmpfs said how to write past it");
    assert_eq!(stats.direct_writes, 0);
    assert_eq!(stats.paired_writes, 60);
    std::fs::remove_dir_all(&root).unwrap();
}
