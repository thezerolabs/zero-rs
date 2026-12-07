//! The scrub in a running runtime: each partition's follower thread reads
//! its log back a step at a time, and a blob worker its blob store, at a
//! rate the configuration bounds; damage they find is in the health and in
//! the counters, and nothing is repaired.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use zero_rs_runtime::{DirStorage, Handle, Outcome, ReplicaDirs, Runtime, RuntimeError, Storage};
use zr_core::{
    BlobRef, Log, LogError, LogReader, Lsn, PartitionId, Records, RoutingSeed, Scrub,
    SnapshotStore, StoreError,
};
use zr_io::{Faults, SimClock, SimDisk};
use zr_store::MemSnapshotStore;
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Ledger};

/// The longest a test waits for what should come much sooner: the bound it
/// states, with room for a loaded machine.
const LONG: Duration = Duration::from_secs(20);
/// The bytes of a segment's header, before its first batch.
const SEG_HEADER: u64 = 64;
/// The bytes of a batch header of the format the log writes.
const FRAME_HEADER: u64 = 48;
/// The log's segments in these tests: small, so that a few hundred
/// commands seal several.
const SEGMENT: u64 = 4096;

fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn deposit(handle: &Handle<Ledger>, key: &str) {
    match handle.command(key.to_string(), Command::Deposit(1)).wait() {
        Outcome::Accepted { .. } => {}
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    }
}

/// The segment files of partition 0's log, oldest first.
fn segments(disk: &SimDisk) -> Vec<String> {
    let mut names: Vec<String> = disk
        .dir("node/p0000/log")
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".seg"))
        .collect();
    names.sort();
    names
}

/// Deposits until partition 0's log has at least `n` segment files.
fn fill(handle: &Handle<Ledger>, disk: &SimDisk, n: usize) {
    let mut at = 0;
    while segments(disk).len() < n {
        at += 1;
        deposit(handle, &format!("account-{}", at % 7));
        assert!(at < 100_000, "the log never reached {n} segments");
    }
}

fn wait_for(what: &str, within: Duration, mut ready: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    while !ready() {
        assert!(start.elapsed() < within, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
    start.elapsed()
}

#[test]
fn a_bit_flipped_in_a_sealed_segment_is_in_the_health_within_an_interval_and_a_pass() {
    const INTERVAL: Duration = Duration::from_millis(100);
    let disk = disk();
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(disk.dir("node")).segment_size(SEGMENT))
        .configure(|cfg| {
            cfg.scrub_interval = INTERVAL;
            cfg.scrub_rate = 1 << 30;
            cfg.scrub_step = 1 << 20;
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    fill(&handle, &disk, 6);
    // Passes go on over a log that is whole, and find nothing.
    wait_for("two passes", LONG, || {
        handle.stats_snapshot(0).unwrap().scrub_passes >= 2
    });
    let health = handle.health();
    assert!(health.is_ok(), "{health:?}");
    let damaged = segments(&disk)[0].clone();
    assert!(disk.corrupt(
        "node/p0000/log",
        &damaged,
        SEG_HEADER + FRAME_HEADER + 1,
        0x40
    ));
    // The interval and a pass of a log of a few segments take a fraction
    // of a second; the wait allows a loaded machine much more.
    let took = wait_for("the damage in the health", LONG, || {
        !handle.health().log_damage.is_empty()
    });
    let health = handle.health();
    assert!(!health.is_ok(), "{health:?}");
    assert_eq!(health.log_damage.len(), 1, "{health:?}");
    let (partition, damage) = &health.log_damage[0];
    assert_eq!(*partition, 0);
    assert_eq!(damage.unit, damaged);
    assert_eq!(damage.offset, SEG_HEADER);
    assert_eq!(damage.why, "batch body fails its checksum");
    assert_eq!(damage.expected.len(), 8);
    assert_ne!(damage.expected, damage.found);
    let stats = handle.stats_snapshot(0).unwrap();
    assert_eq!(stats.scrub_damage, 1, "found after {took:?}");
    // It is counted once, however many passes follow.
    let passes = stats.scrub_passes;
    wait_for("three more passes", LONG, || {
        handle.stats_snapshot(0).unwrap().scrub_passes >= passes + 3
    });
    let stats = handle.stats_snapshot(0).unwrap();
    assert_eq!(stats.scrub_damage, 1);
    assert_eq!(handle.health().log_damage.len(), 1);
    // The partition goes on taking commands.
    deposit(&handle, "after");
    runtime.shutdown();
}

#[test]
fn a_damaged_blob_is_in_the_health_and_counted_once() {
    let disk = disk();
    let store = zr_blob::FileBlobStore::new(disk.dir("blobs")).unwrap();
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(store)
        .configure(|cfg| {
            cfg.blob_workers = 2;
            cfg.scrub_interval = Duration::from_millis(100);
            cfg.scrub_rate = 1 << 30;
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    let blob: BlobRef = handle.store_blob(vec![5u8; 150_000]).wait().unwrap();
    let shard = format!("blobs/{}", &blob.hex()[..2]);
    let name = format!("{}-{}.blob", blob.hex(), blob.len);
    // A byte of the second chunk.
    assert!(disk.corrupt(&shard, &name, 52 + 65540 + 9, 0x01));
    wait_for("the blob's damage in the health", LONG, || {
        handle.health().blob_damage > 0
    });
    let health = handle.health();
    assert!(!health.is_ok(), "{health:?}");
    assert_eq!(health.blob_damage, 1);
    assert_eq!(health.last_blob_damage.len(), 1, "{health:?}");
    assert_eq!(
        health.last_blob_damage[0].unit,
        format!("{}/{name}", &blob.hex()[..2])
    );
    assert_eq!(health.last_blob_damage[0].why, "chunk 1 fails its checksum");
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(handle.health().blob_damage, 1);
    runtime.shutdown();
}

/// Storage whose logs keep their records in memory, and have no scrubber.
struct MemStorage {
    logs: Vec<MemLog>,
}

impl Storage for MemStorage {
    fn check_partitions(&mut self, _partitions: u32) -> Result<(), StoreError> {
        Ok(())
    }

    fn log(&mut self, partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        Ok(Box::new(self.logs[partition as usize].reopen()))
    }

    fn snapshots(
        &mut self,
        _partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        Ok(Some(Box::new(MemSnapshotStore::new())))
    }

    /// Nothing to guard: its logs are this storage's own memory, which no
    /// other runtime opens.
    fn lock(&mut self) -> Result<Option<zero_rs_runtime::DirLock>, RuntimeError> {
        Ok(None)
    }

    fn runs(
        &mut self,
        _build: &mut dyn FnMut(&zero_rs_runtime::RunBook) -> zero_rs_runtime::RunEntry,
    ) -> Result<Option<zero_rs_runtime::RunBook>, StoreError> {
        Ok(None)
    }
}

#[test]
fn a_runtime_whose_logs_have_no_scrubber_runs_as_before_and_counts_no_scrub() {
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .storage(MemStorage {
            logs: vec![MemLog::new(), MemLog::new()],
        })
        .configure(|cfg| {
            cfg.scrub_interval = Duration::from_millis(1);
            cfg.scrub_rate = 1 << 30;
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    for at in 0..200 {
        deposit(&handle, &format!("account-{at}"));
    }
    std::thread::sleep(Duration::from_millis(100));
    for p in 0..2 {
        let stats = handle.stats_snapshot(p).unwrap();
        assert_eq!(
            (stats.scrub_passes, stats.scrub_bytes, stats.scrub_damage),
            (0, 0, 0)
        );
    }
    let health = handle.health();
    assert!(health.is_ok(), "{health:?}");
    assert!(health.log_damage.is_empty());
    assert_eq!(health.blob_damage, 0);
    runtime.shutdown();
}

/// A scrub at a rate of nought reads nothing, so it finds no damage, though
/// there is some. The copy that snapshots are taken from reads the log too,
/// and finds damage it reads, rightly: it is waited for to read the whole log
/// before the damage is made, and reads none of it again.
#[test]
fn a_scrub_rate_of_nought_reads_nothing_and_finds_nothing() {
    let disk = disk();
    let reads = Arc::new(Reads::default());
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(Watched {
            inner: DirStorage::new(disk.dir("node")).segment_size(SEGMENT),
            reads: reads.clone(),
        })
        .configure(|cfg| {
            cfg.scrub_interval = Duration::from_millis(1);
            cfg.scrub_rate = 0;
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    fill(&handle, &disk, 5);
    assert!(reads.written() > Lsn::ZERO);
    wait_for("the readers to read the whole log", LONG, || {
        reads.furthest() >= reads.written()
    });
    assert!(disk.corrupt(
        "node/p0000/log",
        &segments(&disk)[0],
        SEG_HEADER + FRAME_HEADER + 1,
        0x40
    ));
    // Hundreds of the scrub's intervals: no wait for an event, but the time
    // in which one that should not come would.
    std::thread::sleep(Duration::from_millis(300));
    let stats = handle.stats_snapshot(0).unwrap();
    let health = handle.health();
    assert_eq!(
        (stats.scrub_passes, stats.scrub_bytes, stats.scrub_damage),
        (0, 0, 0),
        "{health:?}"
    );
    assert!(health.log_damage.is_empty(), "{health:?}");
    // The follower read the log before the damage and none of it after.
    assert!(health.followers.is_empty(), "{health:?}");
    runtime.shutdown();
}

/// What the logs of a [`Watched`] storage do: whether their readers may read
/// yet, how many reads have returned, the furthest position a reader handed
/// on, and the last position written.
#[derive(Default)]
struct Reads {
    held: Mutex<bool>,
    let_go: Condvar,
    returned: AtomicU64,
    furthest: AtomicU64,
    written: AtomicU64,
}

impl Reads {
    /// From now on a read waits until [`Reads::let_go`].
    fn hold(&self) {
        *self.held.lock().unwrap() = true;
    }

    fn let_go(&self) {
        *self.held.lock().unwrap() = false;
        self.let_go.notify_all();
    }

    /// Waits until the reads are let go, or for [`LONG`]: a test that fails
    /// without letting them go fails on its assertions, not by hanging.
    fn wait_until_let_go(&self) {
        let held = self.held.lock().unwrap();
        drop(
            self.let_go
                .wait_timeout_while(held, LONG, |held| *held)
                .unwrap(),
        );
    }

    fn returned(&self) -> u64 {
        self.returned.load(Ordering::SeqCst)
    }

    fn furthest(&self) -> Lsn {
        Lsn(self.furthest.load(Ordering::SeqCst))
    }

    fn written(&self) -> Lsn {
        Lsn(self.written.load(Ordering::SeqCst))
    }
}

/// Lets the reads go when a test ends, however it ends, so that a runtime
/// dropped in a failing test does not wait for a reader that is held.
struct LetGo(Arc<Reads>);

impl Drop for LetGo {
    fn drop(&mut self) {
        self.0.let_go();
    }
}

/// Storage on a disk whose logs' readers are watched through [`Reads`]:
/// the copy that snapshots are taken from and the subscriptions that catch
/// up read through them. Everything else is the inner storage's.
struct Watched {
    inner: DirStorage,
    reads: Arc<Reads>,
}

impl Storage for Watched {
    fn check_partitions(&mut self, partitions: u32) -> Result<(), StoreError> {
        self.inner.check_partitions(partitions)
    }

    fn check_routing(
        &mut self,
        partitions: u32,
        given: Option<RoutingSeed>,
    ) -> Result<RoutingSeed, StoreError> {
        self.inner.check_routing(partitions, given)
    }

    fn check_partition_routing(
        &mut self,
        partitions: u32,
        given: Option<RoutingSeed>,
        rule: zr_core::PartitionRule,
    ) -> Result<(RoutingSeed, zr_core::PartitionRule), StoreError> {
        self.inner.check_partition_routing(partitions, given, rule)
    }

    fn log(&mut self, partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        Ok(Box::new(WatchedLog {
            log: self.inner.log(partition)?,
            reads: self.reads.clone(),
        }))
    }

    fn snapshots(
        &mut self,
        partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        self.inner.snapshots(partition)
    }

    fn replica(&mut self, partition: PartitionId) -> Result<ReplicaDirs, RuntimeError> {
        self.inner.replica(partition)
    }

    fn write_direct(&mut self) -> Result<(), String> {
        self.inner.write_direct()
    }

    fn runs(
        &mut self,
        build: &mut dyn FnMut(&zero_rs_runtime::RunBook) -> zero_rs_runtime::RunEntry,
    ) -> Result<Option<zero_rs_runtime::RunBook>, StoreError> {
        self.inner.runs(build)
    }

    fn lock(&mut self) -> Result<Option<zero_rs_runtime::DirLock>, RuntimeError> {
        self.inner.lock()
    }

    fn not_local(&self) -> Option<String> {
        self.inner.not_local()
    }
}

struct WatchedLog {
    log: Box<dyn Log>,
    reads: Arc<Reads>,
}

impl Log for WatchedLog {
    fn last(&self) -> Lsn {
        self.log.last()
    }

    fn durable(&self) -> Lsn {
        self.log.durable()
    }

    fn first(&self) -> Lsn {
        self.log.first()
    }

    fn last_chain_hash(&self) -> Option<u64> {
        self.log.last_chain_hash()
    }

    fn max_batch(&self) -> usize {
        self.log.max_batch()
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        self.log.begin_append(records)
    }

    fn begin_change(&mut self, record: &[u8]) -> Result<(), LogError> {
        self.log.begin_change(record)
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        let done = self.log.poll_append();
        if let Some(Ok(last)) = &done {
            self.reads.written.fetch_max(last.0, Ordering::SeqCst);
        }
        done
    }

    fn wait_append(&mut self, timeout: Duration) {
        self.log.wait_append(timeout);
    }

    fn wait_ends_on_bell(&self) -> bool {
        self.log.wait_ends_on_bell()
    }

    fn shares_full_flushes(&self) -> bool {
        self.log.shares_full_flushes()
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        self.log.replay(from, visit)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.log.release_before(lsn)
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Ok(Box::new(WatchedReader {
            reader: self.log.reader()?,
            reads: self.reads.clone(),
        }))
    }

    fn close(&mut self) -> Result<(), LogError> {
        self.log.close()
    }

    fn scrubber(&self) -> Option<Box<dyn Scrub>> {
        self.log.scrubber()
    }
}

struct WatchedReader {
    reader: Box<dyn LogReader>,
    reads: Arc<Reads>,
}

impl LogReader for WatchedReader {
    fn last(&self) -> Lsn {
        self.reader.last()
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        self.reads.wait_until_let_go();
        let furthest = &self.reads.furthest;
        let read = self.reader.read(from, max, &mut |lsn, payload| {
            visit(lsn, payload)?;
            furthest.fetch_max(lsn.0, Ordering::SeqCst);
            Ok(())
        });
        self.reads.returned.fetch_add(1, Ordering::SeqCst);
        read
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.reader.release_before(lsn)
    }

    fn chain_hash_at(&mut self, lsn: Lsn) -> Result<Option<u64>, LogError> {
        self.reader.chain_hash_at(lsn)
    }
}

/// The copy that snapshots are taken from reads the log too. Held behind
/// the damage until it is made, it reads it after and reports it, rightly,
/// as its own error: the scrub at a rate of nought still reads nothing and
/// finds nothing.
#[test]
fn a_scrub_rate_of_nought_reads_nothing_and_finds_nothing_while_a_follower_reads_behind_the_damage()
{
    let disk = disk();
    let reads = Arc::new(Reads::default());
    reads.hold();
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(Watched {
            inner: DirStorage::new(disk.dir("node")).segment_size(SEGMENT),
            reads: reads.clone(),
        })
        .configure(|cfg| {
            cfg.scrub_interval = Duration::from_millis(1);
            cfg.scrub_rate = 0;
        })
        .start()
        .unwrap();
    let _let_go = LetGo(reads.clone());
    let handle = runtime.handle();
    fill(&handle, &disk, 5);
    assert_eq!(reads.furthest(), Lsn::ZERO, "a reader read while held");
    assert!(disk.corrupt(
        "node/p0000/log",
        &segments(&disk)[0],
        SEG_HEADER + FRAME_HEADER + 1,
        0x40
    ));
    reads.let_go();
    // Two reads have returned, so the first is over and the follower thread
    // has done what it does after it.
    wait_for("two reads", LONG, || reads.returned() >= 2);
    let stats = handle.stats_snapshot(0).unwrap();
    let health = handle.health();
    assert_eq!(
        (stats.scrub_passes, stats.scrub_bytes, stats.scrub_damage),
        (0, 0, 0),
        "{health:?}"
    );
    assert!(health.log_damage.is_empty(), "{health:?}");
    assert!(
        health.followers.iter().any(|(partition, name, error)| {
            *partition == 0 && name == "snapshots" && error.contains("checksum")
        }),
        "{health:?}"
    );
    runtime.shutdown();
}

#[test]
fn the_scrub_reads_no_faster_than_its_rate_and_begins_a_pass_no_sooner_than_an_interval() {
    const RATE: u64 = 64 << 10;
    const STEP: u64 = 8 << 10;
    const INTERVAL: Duration = Duration::from_millis(250);
    let disk = disk();
    let started = Instant::now();
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(disk.dir("node")).segment_size(SEGMENT))
        .configure(|cfg| {
            cfg.scrub_interval = INTERVAL;
            cfg.scrub_rate = RATE;
            cfg.scrub_step = STEP;
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    fill(&handle, &disk, 8);
    wait_for("some bytes scrubbed", LONG, || {
        handle.stats_snapshot(0).unwrap().scrub_bytes > 0
    });
    std::thread::sleep(Duration::from_millis(600));
    let stats = handle.stats_snapshot(0).unwrap();
    let elapsed = started.elapsed();
    // The bytes the rate allows in the time, and a step and the batch that
    // ended it ahead of it: each step is paid for after it is taken.
    let allowed = (RATE as f64 * elapsed.as_secs_f64()) as u64 + STEP + SEGMENT;
    assert!(
        stats.scrub_bytes <= allowed,
        "{} bytes in {elapsed:?}, {allowed} allowed",
        stats.scrub_bytes
    );
    // Each pass begins an interval after the one before began.
    let most = (elapsed.as_secs_f64() / INTERVAL.as_secs_f64()) as u64 + 1;
    assert!(
        stats.scrub_passes <= most,
        "{} passes in {elapsed:?}",
        stats.scrub_passes
    );
    runtime.shutdown();
}

#[test]
fn a_scrub_shares_its_rate_between_the_partitions() {
    const RATE: u64 = 256 << 10;
    let disk = disk();
    let started = Instant::now();
    let runtime = Runtime::builder(Ledger)
        .partitions(4)
        .storage(DirStorage::new(disk.dir("node")).segment_size(SEGMENT))
        .configure(|cfg| {
            cfg.scrub_interval = Duration::from_millis(1);
            cfg.scrub_rate = RATE;
            cfg.scrub_step = 4 << 10;
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    fill(&handle, &disk, 8);
    std::thread::sleep(Duration::from_millis(500));
    let elapsed = started.elapsed();
    let total: u64 = (0..4)
        .map(|p| handle.stats_snapshot(p).unwrap().scrub_bytes)
        .sum();
    let allowed = (RATE as f64 * elapsed.as_secs_f64()) as u64 + 4 * ((4 << 10) + SEGMENT);
    assert!(
        total <= allowed,
        "{total} bytes in {elapsed:?}, {allowed} allowed"
    );
    assert!(total > 0);
    runtime.shutdown();
}
