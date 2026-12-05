//! The time a step of the scrub of a blob store takes over files on disk,
//! for the numbers: printed, with no bound on it. The blobs were just
//! written, so most of what it reads is in the page cache: what it measures
//! is the checksums and the SHA-256. `ZR_SCRUB_TIME_BLOBS` sets how many
//! blobs of 4 MiB are stored (2 by default, so that a gate runs it quickly).
//!
//! One test in its own file, so that no other test runs beside it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs_blob::FileBlobStore;
use zr_core::{BlobStore, Scrub};
use zr_io::{Dir, StdDir, StdOptions};

/// The bytes of a step: the runtime's default.
const STEP: u64 = 1 << 20;
const BLOB: usize = 4 << 20;

#[test]
fn a_step_of_a_mebibyte_over_blob_files_on_disk_is_timed() {
    let blobs: u64 = std::env::var("ZR_SCRUB_TIME_BLOBS")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(2);
    let root = std::env::temp_dir().join(format!("zr-blob-scrub-time-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dir = StdDir::open(&root, StdOptions::default()).unwrap();
    let mut store = FileBlobStore::new(dir.clone() as Arc<dyn Dir>).unwrap();
    for n in 0..blobs {
        let mut content = vec![0x33u8; BLOB];
        content[..8].copy_from_slice(&n.to_le_bytes());
        let id = store.begin().unwrap();
        store.write(id, &content).unwrap();
        store.finish(id).unwrap();
    }
    let mut scrub = store.scrubber().expect("a store of files has a scrubber");
    let mut times = Vec::new();
    let mut checked = 0;
    loop {
        let start = Instant::now();
        let step = scrub.step(STEP);
        let took = start.elapsed();
        assert_eq!(step.damage, None);
        checked += step.checked;
        if step.checked >= STEP {
            times.push(took);
        }
        if step.passed {
            break;
        }
    }
    assert!(checked >= blobs * BLOB as u64, "{checked}");
    times.sort();
    let at = |q: f64| times[((times.len() - 1) as f64 * q).round() as usize];
    let total: Duration = times.iter().sum();
    let rate = (times.len() as u64 * STEP) as f64 / total.as_secs_f64() / f64::from(1 << 20);
    println!(
        "blob scrub: {} steps of {STEP} bytes: min {:?}, median {:?}, p99 {:?}, max {:?}; \
         {rate:.0} MiB/s while stepping",
        times.len(),
        at(0.0),
        at(0.5),
        at(0.99),
        at(1.0),
    );
    drop(scrub);
    drop(store);
    drop(dir);
    let _ = std::fs::remove_dir_all(&root);
}
