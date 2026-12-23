//! Runtime configuration defaults, bounds, and `Health::refused` recording for
//! `RuntimeConfig::log_writes_in_flight`, and the cut an open of a log made with
//! writes in flight reports in `Health::log_cut`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::{Duration, Instant};

use std::sync::Arc;
use zero_rs_runtime::{
    DirLock, DirStorage, Outcome, Profile, RunBook, RunEntry, Runtime, RuntimeConfig, RuntimeError,
    Storage,
};

use zr_core::{
    Log, LogError, LogHalt, LogReader, Lsn, OpenCut, OpenDamage, PartitionId, Promise, Records,
    Scrub, SnapshotStore, StoreError,
};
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

/// A log that passes everything on, and says that its open cut off what
/// `cut` names.
struct CutLog {
    inner: Box<dyn Log>,
    cut: Option<OpenCut>,
}

impl Log for CutLog {
    fn last(&self) -> Lsn {
        self.inner.last()
    }
    fn durable(&self) -> Lsn {
        self.inner.durable()
    }
    fn first(&self) -> Lsn {
        self.inner.first()
    }
    fn last_chain_hash(&self) -> Option<u64> {
        self.inner.last_chain_hash()
    }
    fn max_batch(&self) -> usize {
        self.inner.max_batch()
    }
    fn appends_in_flight(&self) -> usize {
        self.inner.appends_in_flight()
    }
    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        self.inner.begin_append(records)
    }
    fn begin_append_with(&mut self, records: &Records, promise: Promise) -> Result<(), LogError> {
        self.inner.begin_append_with(records, promise)
    }
    fn begin_change(&mut self, record: &[u8]) -> Result<(), LogError> {
        self.inner.begin_change(record)
    }
    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        self.inner.poll_append()
    }
    fn wait_append(&mut self, timeout: Duration) {
        self.inner.wait_append(timeout)
    }
    fn wait_ends_on_bell(&self) -> bool {
        self.inner.wait_ends_on_bell()
    }
    fn watch_fd(&mut self, fd: Option<i32>) -> bool {
        self.inner.watch_fd(fd)
    }
    fn set_wake(&mut self, wake: Option<Arc<dyn Fn() + Send + Sync>>) {
        self.inner.set_wake(wake)
    }
    fn shares_full_flushes(&self) -> bool {
        self.inner.shares_full_flushes()
    }
    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        self.inner.replay(from, visit)
    }
    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.inner.release_before(lsn)
    }
    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        self.inner.reader()
    }
    fn note_idle(&mut self) {
        self.inner.note_idle()
    }
    fn close(&mut self) -> Result<(), LogError> {
        self.inner.close()
    }
    fn scrubber(&self) -> Option<Box<dyn Scrub>> {
        self.inner.scrubber()
    }
    fn halt_handle(&self) -> Option<LogHalt> {
        self.inner.halt_handle()
    }
    fn damage_at_open(&self) -> Option<OpenDamage> {
        self.inner.damage_at_open()
    }
    fn cut_at_open(&self) -> Option<OpenCut> {
        self.cut
    }
}

/// A storage whose partition 1's log says its open cut off positions 7 to 9.
struct CutStorage(DirStorage);

fn cut() -> OpenCut {
    OpenCut::new(Lsn(7), 2, Lsn(8), Lsn(9))
}

impl Storage for CutStorage {
    fn check_partitions(&mut self, partitions: u32) -> Result<(), StoreError> {
        self.0.check_partitions(partitions)
    }
    fn log(&mut self, partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        let inner = self.0.log(partition)?;
        let reported = (partition == 1).then(cut);
        Ok(Box::new(CutLog {
            inner,
            cut: reported,
        }))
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

#[test]
fn a_cut_the_log_reports_at_open_is_a_health_warning_with_its_positions() {
    let rt = Runtime::builder(Ledger)
        .storage(CutStorage(DirStorage::memory()))
        .configure(|cfg| cfg.partitions = 2)
        .start()
        .unwrap();
    let health = rt.health();
    assert_eq!(health.log_cut, vec![(1, cut())]);
    let (_, got) = health.log_cut[0];
    assert_eq!(
        (got.at(), got.batches(), got.first(), got.last()),
        (Lsn(7), 2, Lsn(8), Lsn(9))
    );
    assert_eq!(
        got.to_string(),
        "the open cut off positions 7 to 9: a batch it took for a torn write, and 2 sealed \
         batches after it, from position 8 to 9"
    );
    // A warning: the runtime serves.
    assert!(health.is_ok(), "{health:?}");
    assert!(matches!(
        rt.handle()
            .command("k1", Command::Deposit(1))
            .wait_timeout(WAIT),
        Ok(Outcome::Accepted { .. })
    ));
    rt.shutdown();
}

#[test]
fn runtime_refuses_damaged_acknowledged_overlapping_batches_after_idle_or_snapshot() {
    // Part A: Idle mark (no snapshot taken) protects acknowledged overlapping batches.
    {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(49901, clock.clone());
        disk.set_faults(Faults {
            latency: (2_000_000, 2_000_000),
            ..Faults::default()
        });
        disk.set_write_unit(4096);

        let clock_bg = clock.clone();
        let stop_clock = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_clock);
        let pause_clock = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pause_bg = Arc::clone(&pause_clock);
        let ticker = std::thread::spawn(move || {
            while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                if !pause_bg.load(std::sync::atomic::Ordering::Acquire) {
                    clock_bg.advance(500_000);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        });

        let rt = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disk.dir("rt")))
            .configure(|cfg| {
                cfg.log_writes_in_flight = 4;
                cfg.intake_burst = 1;
                cfg.snapshot_every = 1_000_000;
                cfg.snapshot_on_shutdown = false;
            })
            .start()
            .unwrap();
        let h = rt.handle();
        // First append after open runs alone (`first_pending`).
        assert!(matches!(
            h.command("seed", Command::Deposit(1)).wait_timeout(WAIT),
            Ok(Outcome::Accepted { .. })
        ));
        // Pause SimClock so all 4 `log_writes_in_flight` slots fill concurrently
        // (`c > 0`, `unmarked_overlap = true`) regardless of host thread preemption.
        pause_clock.store(true, std::sync::atomic::Ordering::Release);
        let writes_before = disk.stats_in("rt/p0000/log").writes;
        let mut tickets = Vec::new();
        for wave in 0..8 {
            tickets.push(h.command(format!("acct-{wave}"), Command::Deposit(10)));
        }
        let overlap_deadline = Instant::now() + WAIT;
        while disk.stats_in("rt/p0000/log").writes < writes_before + 4 {
            assert!(
                Instant::now() < overlap_deadline,
                "timed out waiting for 4 concurrent WAL writes to begin (started {} of 4)",
                disk.stats_in("rt/p0000/log")
                    .writes
                    .saturating_sub(writes_before)
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        pause_clock.store(false, std::sync::atomic::Ordering::Release);
        for t in tickets {
            assert!(matches!(t.wait_timeout(WAIT), Ok(Outcome::Accepted { .. })));
        }
        // Wait deterministically for the partition thread to enter `Engine::wait`
        // (idle) and land the async idle mark before clean `shutdown()` writes
        // `closed` (and removes `idle`), then restore the unclosed crash state.
        let idle_deadline = Instant::now() + WAIT;
        let saved_idle = loop {
            if let Some(bytes) = disk.read_file("rt/p0000/log", "idle")
                && bytes.len() == 8192
                && bytes.as_chunks::<4096>().0.iter().any(|slot| {
                    &slot[..8] == b"ZRWALI\0\x01"
                        && u64::from_le_bytes(slot[24..32].try_into().unwrap()) >= 9
                })
            {
                break Some(bytes);
            }
            assert!(
                Instant::now() < idle_deadline,
                "timed out waiting for post-burst async idle mark (last >= 9) to land on disk"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        rt.shutdown();
        stop_clock.store(true, std::sync::atomic::Ordering::Relaxed);
        ticker.join().unwrap();
        let _ = disk.dir("rt/p0000/log").remove("closed");
        if let Some(idle_bytes) = saved_idle {
            let mut f = disk.dir("rt/p0000/log").create("idle").unwrap();
            f.write_at(0, &idle_bytes).unwrap();
            f.sync().unwrap();
        }
        disk.dir("rt/p0000/log").sync().unwrap();
        disk.crash();
        assert!(
            !disk
                .durable_names("rt/p0000/log")
                .contains(&"closed".to_string()),
            "simulated crash must not leave a `closed` record"
        );

        // Corrupt the last batch's body at rest (at 4096 * (batches - 1) + 48).
        // Without an idle mark, even at K = 1..4 a damaged last batch body (or damaged
        // overlapping tail batch) is silently cut off on reopen!
        let seg_bytes = disk
            .read_file("rt/p0000/log", "0000000001.seg")
            .expect("segment 1 exists");
        let mut off = 64usize;
        let mut batch_offsets = Vec::new();
        while off + 48 <= seg_bytes.len() {
            let count = u32::from_le_bytes(seg_bytes[off + 4..off + 8].try_into().unwrap());
            if count == 0 {
                break;
            }
            batch_offsets.push((off, seg_bytes[off + 40] & 0x0f));
            let body_len =
                u32::from_le_bytes(seg_bytes[off + 32..off + 36].try_into().unwrap()) as usize;
            let pad =
                u16::from_le_bytes(seg_bytes[off + 42..off + 44].try_into().unwrap()) as usize;
            off += 48 + body_len + pad;
        }
        assert!(
            batch_offsets.iter().any(|&(_, c)| c > 0),
            "expected at least one overlapping batch (c > 0), got {batch_offsets:?}"
        );
        let &(target_off, _) = batch_offsets.last().unwrap();
        assert!(disk.corrupt(
            "rt/p0000/log",
            "0000000001.seg",
            target_off as u64 + 48,
            0xff
        ));

        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        let res = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disk.dir("rt")))
            .configure(|cfg| {
                cfg.log_writes_in_flight = 4;
                cfg.snapshot_every = 1_000_000;
                cfg.snapshot_on_shutdown = false;
            })
            .start();
        match res {
            Err(RuntimeError::Log {
                partition: 0,
                error: LogError::Corrupt { .. },
            }) => {}
            Ok(bad_rt) => {
                bad_rt.shutdown();
                panic!(
                    "restarting after damage at rest to an acknowledged batch after going idle \
                     must fail with RuntimeError::Log(Corrupt), not silently cut acknowledged \
                     commits"
                );
            }
            Err(other) => panic!("expected RuntimeError::Log(Corrupt), got {other:?}"),
        }
    }

    // Part B: Durable snapshot floor (`Storage::log_at_least`) protects acknowledged
    // batches even when no `idle` mark is present on disk (e.g., 0.4.0 directory or
    // crash before going idle).
    {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(49903, clock);
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        disk.set_write_unit(4096);

        let rt = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disk.dir("rt")))
            .configure(|cfg| {
                cfg.log_writes_in_flight = 4;
                cfg.snapshot_every = 2;
                cfg.snapshot_on_shutdown = false;
            })
            .start()
            .unwrap();
        let h = rt.handle();
        for i in 0..4 {
            assert!(matches!(
                h.command(format!("snap-{i}"), Command::Deposit(5))
                    .wait_timeout(WAIT),
                Ok(Outcome::Accepted { .. })
            ));
        }
        let snap_deadline = Instant::now() + WAIT;
        while !disk
            .durable_names("rt/p0000/snap")
            .iter()
            .any(|n| n.ends_with(".snap"))
        {
            assert!(
                Instant::now() < snap_deadline,
                "timed out waiting for durable snapshot before shutdown"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(10));
        rt.shutdown();

        // Remove both `closed` and `idle` so ONLY the durable snapshot floor remains,
        // then corrupt the last batch's body in 0000000001.seg below the snapshot floor.
        let _ = disk.dir("rt/p0000/log").remove("closed");
        let _ = disk.dir("rt/p0000/log").remove("idle");
        disk.dir("rt/p0000/log").sync().unwrap();
        disk.crash();

        let mut segs: Vec<String> = disk
            .durable_names("rt/p0000/log")
            .into_iter()
            .filter(|n| n.ends_with(".seg"))
            .collect();
        segs.sort();
        let (seg_name, target_off) = segs
            .into_iter()
            .rev()
            .find_map(|name| {
                let seg_bytes = disk.read_file("rt/p0000/log", &name)?;
                let mut off = 64usize;
                let mut last_off = None;
                while off + 48 <= seg_bytes.len() {
                    let count = u32::from_le_bytes(seg_bytes[off + 4..off + 8].try_into().unwrap());
                    if count == 0 {
                        break;
                    }
                    last_off = Some(off);
                    let body_len =
                        u32::from_le_bytes(seg_bytes[off + 32..off + 36].try_into().unwrap())
                            as usize;
                    let pad = u16::from_le_bytes(seg_bytes[off + 42..off + 44].try_into().unwrap())
                        as usize;
                    off += 48 + body_len + pad;
                }
                last_off.map(|o| (name, o))
            })
            .expect("batch in active segment");
        assert!(disk.corrupt("rt/p0000/log", &seg_name, target_off as u64 + 48, 0xff));

        let res = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disk.dir("rt")))
            .configure(|cfg| {
                cfg.log_writes_in_flight = 4;
                cfg.snapshot_every = 2;
                cfg.snapshot_on_shutdown = false;
            })
            .start();
        assert!(
            matches!(
                res,
                Err(RuntimeError::Log {
                    partition: 0,
                    error: LogError::Corrupt { .. },
                })
            ),
            "expected snapshot floor to refuse WAL truncation with LogError::Corrupt"
        );
    }
}

#[test]
fn log_reuse_segments_defaults_to_zero_refuses_unsupported_and_pools_released_segments() {
    assert_eq!(RuntimeConfig::default().log_reuse_segments, 0);
    assert_eq!(
        RuntimeConfig::for_profile(Profile::Frugal).log_reuse_segments,
        0
    );
    assert_eq!(
        RuntimeConfig::for_profile(Profile::Latency).log_reuse_segments,
        0
    );

    let plain_rt = Runtime::builder(Ledger)
        .storage(PlainStorage(DirStorage::memory()))
        .configure(|cfg| cfg.log_reuse_segments = 2)
        .start()
        .unwrap();
    let why = has_refusal(&plain_rt, "log_reuse_segments").expect("default Storage must refuse");
    assert!(!why.is_empty());
    plain_rt.shutdown();

    let clock = SimClock::new(0);
    let disk = SimDisk::new(49907, clock);
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let storage = DirStorage::new(disk.dir("rt")).segment_size(64 * 1024);
    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(storage)
        .configure(|cfg| {
            cfg.log_reuse_segments = 2;
            cfg.snapshot_every = 16;
            cfg.snapshot_on_shutdown = false;
        })
        .start()
        .unwrap();
    assert_eq!(has_refusal(&rt, "log_reuse_segments"), None);
    let h = rt.handle();
    for i in 0..80 {
        assert!(matches!(
            h.command(format!("reuse-{i}"), Command::Pad(4000))
                .wait_timeout(WAIT),
            Ok(Outcome::Accepted { .. })
        ));
    }
    let pool_deadline = Instant::now() + WAIT;
    while !disk
        .durable_names("rt/p0000/log")
        .iter()
        .any(|n| n.ends_with(".pool"))
    {
        assert!(
            Instant::now() < pool_deadline,
            "timed out waiting for released WAL segments to enter .pool: {:?}",
            disk.durable_names("rt/p0000/log")
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    rt.shutdown();
}
