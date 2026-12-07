//! Runtime configuration defaults, bounds, and `Health::refused` recording for
//! `RuntimeConfig::log_writes_in_flight`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Duration;

use zero_rs_runtime::{
    DirLock, DirStorage, Outcome, Profile, RunBook, RunEntry, Runtime, RuntimeConfig, RuntimeError,
    Storage,
};
use zr_core::{Log, PartitionId, SnapshotStore, StoreError};
use zr_io::{Faults, SimClock, SimDisk, StdDir, StdOptions};
use zr_testkit::ledger::{Command, Ledger};

struct PlainStorage(DirStorage);

impl Storage for PlainStorage {
    fn check_partitions(&mut self, partitions: u32) -> Result<(), StoreError> {
        self.0.check_partitions(partitions)
    }
    fn log(&mut self, partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        self.0.log(partition)
    }
    fn snapshots(
        &mut self,
        partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        self.0.snapshots(partition)
    }
    fn lock(&mut self) -> Result<Option<DirLock>, RuntimeError> {
        self.0.lock()
    }
    fn runs(
        &mut self,
        build: &mut dyn FnMut(&RunBook) -> RunEntry,
    ) -> Result<Option<RunBook>, StoreError> {
        self.0.runs(build)
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const WAIT: Duration = Duration::from_secs(10);

fn has_refusal(runtime: &Runtime<Ledger>, setting: &str) -> Option<String> {
    runtime
        .health()
        .refused
        .into_iter()
        .find(|(name, _)| *name == setting)
        .map(|(_, why)| why)
}

#[test]
fn defaults_are_one_in_both_profiles_and_bounds_are_checked() {
    assert_eq!(RuntimeConfig::default().log_writes_in_flight, 1);
    assert_eq!(
        RuntimeConfig::for_profile(Profile::Frugal).log_writes_in_flight,
        1
    );
    assert_eq!(
        RuntimeConfig::for_profile(Profile::Latency).log_writes_in_flight,
        1
    );

    for bad in [0usize, 17, 64] {
        let err = Runtime::builder(Ledger)
            .memory()
            .configure(|cfg| cfg.log_writes_in_flight = bad)
            .start()
            .err()
            .expect("invalid log_writes_in_flight must be refused");
        match err {
            RuntimeError::Config(msg) => {
                assert!(
                    msg.contains("log_writes_in_flight"),
                    "error must name log_writes_in_flight: {msg}"
                );
            }
            other => panic!("expected RuntimeError::Config, got {other:?}"),
        }
    }
}

#[test]
fn unsupported_backends_record_refusal_and_start_at_one() {
    // 1. Default Storage::log_writes_in_flight refuses when not overridden.
    let plain_rt = Runtime::builder(Ledger)
        .storage(PlainStorage(DirStorage::memory()))
        .configure(|cfg| cfg.log_writes_in_flight = 4)
        .start()
        .unwrap();
    let why = has_refusal(&plain_rt, "log_writes_in_flight").expect("default Storage must refuse");
    assert!(!why.is_empty());
    assert!(matches!(
        plain_rt
            .handle()
            .command("k1", Command::Deposit(1))
            .wait_timeout(WAIT),
        Ok(Outcome::Accepted { .. })
    ));
    plain_rt.shutdown();

    // 2. SimDisk with shared full flushes refuses K > 1.
    let disk = SimDisk::new(7, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        flush_latency: (0, 0),
        ..Faults::default()
    });
    disk.set_shared_full_flush(true);
    let shared_rt = Runtime::builder(Ledger)
        .storage(DirStorage::new(disk.dir("rt")))
        .configure(|cfg| cfg.log_writes_in_flight = 4)
        .start()
        .unwrap();
    assert!(
        has_refusal(&shared_rt, "log_writes_in_flight").is_some(),
        "shared full flush must refuse log_writes_in_flight"
    );
    shared_rt.shutdown();

    // 3. StdDir without io_uring refuses K > 1.
    let root =
        TempDirGuard(std::env::temp_dir().join(format!("zr-rt-k-nouring-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&root.0);
    let dir = StdDir::open(
        &root.0,
        StdOptions {
            uring: false,
            ..StdOptions::default()
        },
    )
    .unwrap();
    let std_rt = Runtime::builder(Ledger)
        .storage(DirStorage::new(dir))
        .configure(|cfg| cfg.log_writes_in_flight = 4)
        .start()
        .unwrap();
    assert!(
        has_refusal(&std_rt, "log_writes_in_flight").is_some(),
        "StdDir without io_uring must refuse log_writes_in_flight"
    );
    std_rt.shutdown();
}

#[test]
fn capable_sim_storage_accepts_log_writes_in_flight_without_refusal() {
    let disk = SimDisk::new(9, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk.set_write_unit(4096);
    let rt = Runtime::builder(Ledger)
        .storage(DirStorage::new(disk.dir("rt")))
        .configure(|cfg| cfg.log_writes_in_flight = 4)
        .start()
        .unwrap();
    assert_eq!(has_refusal(&rt, "log_writes_in_flight"), None);
    let handle = rt.handle();
    for i in 0..8 {
        assert!(matches!(
            handle
                .command(format!("k{i}"), Command::Deposit(1))
                .wait_timeout(WAIT),
            Ok(Outcome::Accepted { .. })
        ));
    }
    rt.shutdown();
    assert_eq!(disk.stats().shared_unit_writes, 0);
}
