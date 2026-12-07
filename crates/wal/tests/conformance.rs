//! The log against the conformance suite every log backend has to pass.

use std::sync::Arc;

use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{Dir, SimClock, SimDisk, StdDir, StdOptions, SyncMode};
use zr_testkit::{check_log, check_log_on_disk};

use zero_rs_wal::{Wal, WalConfig};

/// A log on the simulated disk, where time passes only when someone says
/// so: every poll moves the clock on, so that appends complete.
struct Ticking {
    wal: Wal,
    clock: SimClock,
}

impl Log for Ticking {
    fn last(&self) -> Lsn {
        self.wal.last()
    }

    fn first(&self) -> Lsn {
        self.wal.first()
    }

    fn max_batch(&self) -> usize {
        self.wal.max_batch()
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        self.wal.begin_append(records)
    }

    fn begin_change(&mut self, record: &[u8]) -> Result<(), LogError> {
        self.wal.begin_change(record)
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        self.clock.advance(25_000);
        self.wal.poll_append()
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        self.wal.replay(from, visit)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.wal.release_before(lsn)
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        self.wal.reader()
    }
}

#[test]
fn passes_the_suite_on_a_simulated_disk() {
    for segment_size in [4096, 16 * 1024] {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(11, clock.clone());
        check_log(&mut || {
            let wal = Wal::open(
                disk.dir("wal"),
                WalConfig {
                    segment_size,
                    ..WalConfig::default()
                },
            )
            .unwrap();
            Box::new(Ticking {
                wal,
                clock: clock.clone(),
            })
        });
    }
}

#[test]
fn passes_the_suite_on_a_real_directory() {
    let root = std::env::temp_dir().join(format!("zr-wal-conformance-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for uring in [true, false] {
        let path = root.join(if uring { "a" } else { "b" });
        let opts = StdOptions {
            sync: SyncMode::Os,
            uring,
            ..StdOptions::default()
        };
        check_log(&mut || {
            let dir: Arc<dyn Dir> = StdDir::open(&path, opts).unwrap();
            Box::new(
                Wal::open(
                    dir,
                    WalConfig {
                        segment_size: 32 * 1024,
                        ..WalConfig::default()
                    },
                )
                .unwrap(),
            )
        });
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Opens the log in a directory of the suite's own disk.
fn opened(dir: Arc<dyn Dir>, segment_size: u64) -> Result<Box<dyn Log>, LogError> {
    Ok(Box::new(Wal::open(
        dir,
        WalConfig {
            segment_size,
            ..WalConfig::default()
        },
    )?))
}

#[test]
fn passes_the_suite_through_power_cuts_on_a_simulated_disk() {
    for segment_size in [4096, 16 * 1024] {
        check_log_on_disk(&mut |dir| opened(dir, segment_size));
    }
}
