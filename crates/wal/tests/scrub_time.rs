//! The time a step of the scrub takes over a log on disk, for the numbers:
//! printed, with no bound on it. The log is written past the page cache
//! where the directory can, so that the first pass reads from the device and
//! the second from the page cache.
//!
//! The sizes come from the environment, small by default so that a gate
//! runs it quickly: `ZR_SCRUB_TIME_MIB`, the log (4 MiB), and
//! `ZR_SCRUB_TIME_SEGMENT_MIB`, its segments (1 MiB).
//!
//! One test in its own file, so that no other test runs beside it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use zr_core::{Log, Records, Scrub};
use zr_io::{Dir, StdDir, StdOptions};

use zero_rs_wal::{Wal, WalConfig};

/// The bytes of a step: the runtime's default.
const STEP: u64 = 1 << 20;

/// The time of each step that read a whole step's bytes, in one pass.
fn timed_pass(scrub: &mut dyn Scrub) -> (Vec<Duration>, u64) {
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
            return (times, checked);
        }
    }
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(default)
}

fn summary(what: &str, mut times: Vec<Duration>, checked: u64) {
    assert!(!times.is_empty(), "{what}: no whole step");
    times.sort();
    let at = |q: f64| times[((times.len() - 1) as f64 * q).round() as usize];
    let total: Duration = times.iter().sum();
    let rate = (times.len() as u64 * STEP) as f64 / total.as_secs_f64() / f64::from(1 << 20);
    println!(
        "{what}: {} steps of {STEP} bytes ({checked} bytes in the pass): min {:?}, median {:?}, \
         p99 {:?}, max {:?}; {rate:.0} MiB/s while stepping",
        times.len(),
        at(0.0),
        at(0.5),
        at(0.99),
        at(1.0),
    );
}

#[test]
fn a_step_of_a_mebibyte_over_a_log_on_disk_is_timed() {
    let mib = number("ZR_SCRUB_TIME_MIB", 4);
    let segment = number("ZR_SCRUB_TIME_SEGMENT_MIB", 1) << 20;
    let root = std::env::temp_dir().join(format!("zr-wal-scrub-time-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let opts = StdOptions {
        direct_io: true,
        ..StdOptions::default()
    };
    let dir = StdDir::open(&root, opts).unwrap();
    let cfg = WalConfig {
        segment_size: segment,
        ..WalConfig::default()
    };
    let mut wal = Wal::open(dir.clone() as Arc<dyn Dir>, cfg).unwrap();
    // Batches of about 64 KiB.
    let payload = vec![0x5au8; 4000];
    let mut records = Records::new();
    for _ in 0..16 {
        records.push(&payload);
    }
    for _ in 0..(mib << 20) / (16 * 4016) {
        wal.begin_append(&records).unwrap();
        loop {
            if let Some(result) = wal.poll_append() {
                result.unwrap();
                break;
            }
            wal.wait_append(Duration::from_millis(50));
        }
    }
    let direct = dir.stats().direct_writes;
    let mut scrub = wal.scrubber().expect("a log in segments has a scrubber");
    let (first, checked) = timed_pass(&mut *scrub);
    summary(
        &format!("first pass ({direct} writes past the page cache)"),
        first,
        checked,
    );
    let (second, checked) = timed_pass(&mut *scrub);
    summary("second pass (from the page cache)", second, checked);
    // All but the segment being written.
    assert!(checked >= (mib << 20) - 2 * segment, "{checked}");
    drop(scrub);
    drop(wal);
    drop(dir);
    let _ = std::fs::remove_dir_all(&root);
}
