//! A disk that never answers: a partition whose write-and-sync never ends
//! acknowledges nothing more, and a shutdown waits for it no longer than
//! its grace and a margin. A thread that cannot end is left behind, and
//! said to be; it does no more than the call it is held in, and holds the
//! storage until it ends, so that no other runtime opens it meanwhile.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    DirStorage, GroupConfig, Handle, Health, Inbound, Outcome, PeerLinks, ReplicaConfig, Runtime,
    RuntimeConfig, RuntimeError,
};
use zr_core::{
    BlobRef, BlobStore, BlobWriteId, Committed, Hooks, IdemKey, Lsn, PartitionId, RefusalCode,
    Sink, SinkError, StoreError,
};
use zr_io::{
    Dir, DirLock, Doorbell, Faults, File, IoBuf, Pending, SimClock, SimDisk, StdDir, StdOptions,
};
use zr_testkit::ledger::{Answer, Balance, Command, Fact, Ledger, Query};

/// The routing seed of the groups these tests start.
const GROUP_SEED: zr_core::RoutingSeed = zr_core::RoutingSeed::from_bytes([7; 16]);

const MS: u64 = 1_000_000;

/// How long a write-and-sync may be outstanding before its partition is
/// stalled, in these tests.
const STALL_AFTER: Duration = Duration::from_millis(300);

/// How often the runtime looks for stalls: a quarter of `stall_after`, and
/// at least four times a second.
fn tick(stall_after: Duration) -> Duration {
    (stall_after / 4).min(Duration::from_millis(250))
}

/// The grace a shutdown gives the disk in these tests.
const GRACE: Duration = Duration::from_secs(1);

/// What a shutdown may take past its grace by design: the margin it gives
/// the threads it stops to end.
const MARGIN: Duration = Duration::from_secs(1);

/// What a busy machine may add to a wait, on top of what is promised.
const SLACK: Duration = Duration::from_secs(10);

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The calls that change the storage, made through a [`StuckDir`] and
/// counted as they return.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Made {
    /// Files created.
    creates: usize,
    /// Writes of files, and writes-and-syncs begun.
    writes: usize,
    /// Syncs of files and of directories.
    syncs: usize,
    /// Removals, renames and changes of length.
    others: usize,
}

/// Holds the writes and syncs of the log's files while it is shut, as a
/// device that never answers would, and lets them go when it opens. It
/// counts the threads it holds, and the calls made that change the
/// storage.
#[derive(Default)]
struct Gate {
    shut: Mutex<bool>,
    opened: Condvar,
    holding: AtomicUsize,
    /// Writes-and-syncs held so far, in a directory that does not block.
    held: AtomicUsize,
    made: Mutex<Made>,
}

impl Gate {
    /// Counts a call that changed the storage.
    fn count(&self, call: impl FnOnce(&mut Made)) {
        call(&mut lock(&self.made));
    }

    /// The calls made so far that changed the storage.
    fn made(&self) -> Made {
        *lock(&self.made)
    }

    fn shut(&self) {
        *lock(&self.shut) = true;
    }

    fn open(&self) {
        *lock(&self.shut) = false;
        self.opened.notify_all();
    }

    fn is_shut(&self) -> bool {
        *lock(&self.shut)
    }

    /// Waits until the gate is open.
    fn pass(&self) {
        let mut shut = lock(&self.shut);
        if !*shut {
            return;
        }
        self.holding.fetch_add(1, Ordering::SeqCst);
        while *shut {
            shut = self
                .opened
                .wait(shut)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        self.holding.fetch_sub(1, Ordering::SeqCst);
    }

    /// How many threads wait at the gate now.
    fn holding(&self) -> usize {
        self.holding.load(Ordering::SeqCst)
    }

    /// How many writes-and-syncs have been held so far, in a directory that
    /// does not block.
    fn held(&self) -> usize {
        self.held.load(Ordering::SeqCst)
    }

    /// Waits until no thread waits at the gate.
    fn wait_empty(&self) {
        let start = Instant::now();
        while self.holding() > 0 {
            assert!(start.elapsed() < PATIENCE, "a thread stayed at the gate");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Opens the gate when dropped, so that a test that fails lets go of the
/// threads it held.
struct Opens(Arc<Gate>);

impl Drop for Opens {
    fn drop(&mut self) {
        self.0.open();
    }
}

/// A directory whose log files, those in a directory named `log` (a
/// partition's own) or `batches` (a replica's), hang while the gate is
/// shut: a write-and-sync begun then neither ends nor fails, a sync does
/// not return, and a file dropped with a write held waits for the gate, as
/// a file that waits for the kernel does. Or, for a directory that
/// `blocks`, a write-and-sync is not begun until the gate opens, as on a
/// file that writes and syncs before it returns. Or, for a directory that
/// holds only `releases`, a log file emptied (its length set to none) does
/// not sync while the gate is shut, as when a release of the log meets a
/// disk that stalls, and no write is held.
struct StuckDir {
    inner: Arc<dyn Dir>,
    gate: Arc<Gate>,
    log: bool,
    blocks: bool,
    releases: bool,
}

impl StuckDir {
    fn wrap(inner: Arc<dyn Dir>, gate: &Arc<Gate>, log: bool) -> Arc<dyn Dir> {
        StuckDir::make(inner, gate, log, false, false)
    }

    /// A directory whose log files block in a write-and-sync while the
    /// gate is shut.
    fn blocking(inner: Arc<dyn Dir>, gate: &Arc<Gate>) -> Arc<dyn Dir> {
        StuckDir::make(inner, gate, false, true, false)
    }

    /// A directory where only a release of the log is held while the gate
    /// is shut: the sync of a log file it has emptied.
    fn releasing(inner: Arc<dyn Dir>, gate: &Arc<Gate>) -> Arc<dyn Dir> {
        StuckDir::make(inner, gate, false, false, true)
    }

    fn make(
        inner: Arc<dyn Dir>,
        gate: &Arc<Gate>,
        log: bool,
        blocks: bool,
        releases: bool,
    ) -> Arc<dyn Dir> {
        Arc::new(StuckDir {
            inner,
            gate: gate.clone(),
            log,
            blocks,
            releases,
        })
    }

    fn file(&self, inner: Box<dyn File>) -> Box<dyn File> {
        Box::new(StuckFile {
            inner,
            gate: self.gate.clone(),
            log: self.log,
            blocks: self.blocks,
            releases: self.releases,
            emptied: false,
            held: None,
        })
    }

    /// Counts the call that returned `done`.
    fn made<T>(&self, done: io::Result<T>, call: impl FnOnce(&mut Made)) -> io::Result<T> {
        self.gate.count(call);
        done
    }
}

impl Dir for StuckDir {
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.file(self.inner.open(name)?))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        let created = self.made(self.inner.create(name), |m| m.creates += 1);
        Ok(self.file(created?))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.made(self.inner.remove(name), |m| m.others += 1)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.made(self.inner.rename(from, to), |m| m.others += 1)
    }

    fn sync(&self) -> io::Result<()> {
        self.made(self.inner.sync(), |m| m.syncs += 1)
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        let log = name == "log" || name == "batches";
        Ok(StuckDir::make(
            self.inner.subdir(name)?,
            &self.gate,
            log,
            self.blocks,
            self.releases,
        ))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }
}

struct StuckFile {
    inner: Box<dyn File>,
    gate: Arc<Gate>,
    log: bool,
    blocks: bool,
    releases: bool,
    /// Whether its length was set to none through this handle.
    emptied: bool,
    held: Option<(u64, IoBuf)>,
}

impl StuckFile {
    /// Counts the call that returned `done`.
    fn made<T>(&self, done: io::Result<T>, call: impl FnOnce(&mut Made)) -> io::Result<T> {
        self.gate.count(call);
        done
    }
}

impl File for StuckFile {
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let done = self.inner.write_at(offset, data);
        self.made(done, |m| m.writes += 1)
    }

    fn sync(&mut self) -> io::Result<()> {
        if self.log && (!self.releases || self.emptied) {
            self.gate.pass();
        }
        let done = self.inner.sync();
        self.made(done, |m| m.syncs += 1)
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.emptied |= len == 0;
        let done = self.inner.set_len(len);
        self.made(done, |m| m.others += 1)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        if self.held.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let writes_held = self.log && !self.releases;
        if writes_held && self.blocks {
            self.gate.pass();
        } else if writes_held && self.gate.is_shut() {
            self.held = Some((offset, buf));
            self.gate.held.fetch_add(1, Ordering::SeqCst);
            return Ok(());
        }
        let done = self.inner.begin_write_sync(offset, buf);
        self.made(done, |m| m.writes += 1)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        if self.held.is_none() {
            return self.inner.poll_write_sync();
        }
        if self.gate.is_shut() {
            return None;
        }
        let (offset, buf) = self.held.take()?;
        let result = self
            .inner
            .write_at(offset, &buf)
            .and_then(|()| self.inner.sync());
        self.gate.count(|m| m.writes += 1);
        Some((buf, result))
    }

    fn wait_write_sync(&mut self, timeout: Duration) {
        if self.held.is_none() {
            return self.inner.wait_write_sync(timeout);
        }
        if !self.gate.is_shut() {
            // The next poll makes the write.
            return;
        }
        match Doorbell::current() {
            Some(bell) => {
                bell.wait(timeout);
            }
            None => std::thread::park_timeout(timeout),
        }
    }

    fn wait_ends_on_bell(&self) -> bool {
        self.held.is_some() && Doorbell::current().is_some()
    }
}

impl Drop for StuckFile {
    fn drop(&mut self) {
        if self.held.is_some() {
            self.gate.pass();
        }
    }
}

/// A disk in memory whose writes take no time.
fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

/// Links for a group of one: there is nobody to send to.
struct Alone;

impl PeerLinks for Alone {
    fn start(&self, _inbound: Arc<dyn Inbound>) -> io::Result<()> {
        Ok(())
    }

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, _to: u16, _version: u16, _message: Bytes) -> bool {
        false
    }

    fn stop(&self) {}
}

/// Timers for a group of one that takes the lead quickly.
fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

/// One partition, alone or the only replica of a group of one, with its
/// data in `root`.
fn start(root: Arc<dyn Dir>, group: bool) -> Runtime<Ledger> {
    start_with(root, group, |_| {}, None).unwrap()
}

/// As [`start`], with the settings changed by `change` after those of
/// these tests, and a sink if one is given.
fn start_with(
    root: Arc<dyn Dir>,
    group: bool,
    change: impl FnOnce(&mut RuntimeConfig),
    sink: Option<SlowSink>,
) -> Result<Runtime<Ledger>, RuntimeError> {
    start_on(DirStorage::new(root), group, change, sink)
}

/// As [`start_with`], on `storage`.
fn start_on(
    storage: DirStorage,
    group: bool,
    change: impl FnOnce(&mut RuntimeConfig),
    sink: Option<SlowSink>,
) -> Result<Runtime<Ledger>, RuntimeError> {
    let mut builder = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|cfg| {
            cfg.shutdown_grace = GRACE;
            cfg.stall_after = STALL_AFTER;
            change(cfg);
        })
        .storage(storage);
    if let Some(sink) = sink {
        let mut sink = Some(sink);
        builder = builder.sink(move |_| Box::new(sink.take().expect("one partition")));
    }
    let builder = if group {
        let mut cfg = GroupConfig::new(9, 0, 1, GROUP_SEED);
        cfg.new_group = true;
        cfg.tune = quick;
        builder.group(cfg, Arc::new(Alone))
    } else {
        builder
    };
    builder.start()
}

/// A directory of the system for the test `tag`, empty.
fn system_dir(tag: &str) -> (PathBuf, Arc<dyn Dir>) {
    let path = std::env::temp_dir().join(format!("zr-stalls-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    let dir: Arc<dyn Dir> = StdDir::open(&path, StdOptions::default()).unwrap();
    (path, dir)
}

/// Waits until every thread the shutdown left running has ended.
fn wait_left_ended(handle: &Handle<Ledger>) {
    let start = Instant::now();
    while handle.health().left_running > 0 {
        assert!(
            start.elapsed() < PATIENCE,
            "a thread left at shutdown never ended: {:?}",
            handle.health()
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A deposit to `key` under `idem`, sent again while the partition is not
/// yet ready for it; returns the balance it was accepted with.
fn deposit(handle: &Handle<Ledger>, key: &str, idem: u128) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "the deposit was never accepted");
        let outcome = handle
            .command_once(key, IdemKey(idem), Command::Deposit(1))
            .wait_timeout(PATIENCE)
            .unwrap_or_else(|_| panic!("no answer within {PATIENCE:?}"));
        match outcome {
            Outcome::Accepted {
                reply: Balance(balance),
                ..
            } => return balance,
            Outcome::Refused(refusal)
                if matches!(
                    refusal.code,
                    RefusalCode::NotLeader | RefusalCode::Overloaded
                ) =>
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            other => panic!("expected the deposit to be accepted, got {other:?}"),
        }
    }
}

/// Shuts the runtime down on a thread of its own and returns how long it
/// took, or fails the test if it takes longer than the grace, the margin
/// and some slack. The gate is opened then either way, so that nothing is
/// left waiting once the test is over.
fn shut_down(runtime: Runtime<Ledger>, gate: &Arc<Gate>) -> Duration {
    let grace = runtime.config().shutdown_grace;
    let (done, took) = mpsc::channel();
    let start = Instant::now();
    std::thread::spawn(move || {
        runtime.shutdown();
        let _ = done.send(start.elapsed());
    });
    let bound = grace + MARGIN + SLACK;
    match took.recv_timeout(bound) {
        Ok(took) => {
            println!("the shutdown took {took:?}, for a grace of {grace:?}");
            took
        }
        Err(_) => {
            gate.open();
            panic!("the shutdown took longer than {bound:?}");
        }
    }
}

/// A partition whose write never ends, and whose log file then waits for
/// it when dropped: the shutdown gives the disk its grace, stops waiting
/// at the margin after it, and says which partition it left behind.
fn a_shutdown_leaves_behind_a_partition_whose_disk_never_answers(group: bool) {
    let disk = disk();
    let gate = Arc::new(Gate::default());
    let _opens = Opens(gate.clone());
    let runtime = start(StuckDir::wrap(disk.dir("data"), &gate, false), group);
    let handle = runtime.handle();
    assert_eq!(deposit(&handle, "a", 1), 1);

    gate.shut();
    let call = handle.command_once("a", IdemKey(2), Command::Deposit(1));
    // Long enough for the write to have begun, and to be held.
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        !call.is_ready(),
        "a command was answered before it was durable"
    );

    let took = shut_down(runtime, &gate);
    assert!(took >= GRACE, "the shutdown gave the disk only {took:?}");
    // The thread that waits for the disk is still waiting, and nothing
    // waits for it.
    assert!(gate.holding() > 0, "nothing was left waiting for the disk");
    let health = handle.health();
    assert!(
        health
            .stopped
            .iter()
            .any(|(partition, reason)| *partition == 0
                && reason.contains("left running at shutdown")),
        "{health:?}"
    );
    // The thread told is the one that waits for the disk, and no other: a
    // replica's own thread ends at its grace, and the followers are given
    // their time even though a partition was left behind.
    let waits = if group {
        "its disk thread had not ended"
    } else {
        "its thread had not ended"
    };
    let told: Vec<_> = health
        .stopped
        .iter()
        .flat_map(|(partition, reason)| {
            reason
                .split("; ")
                .filter(|said| said.starts_with("left running at shutdown"))
                .map(move |said| (*partition, said))
        })
        .collect();
    assert!(
        told.len() == 1 && told[0].1.contains(waits),
        "expected one thread left, partition 0's that waits for the disk: {told:?}"
    );
    assert!(health.followers.is_empty(), "{health:?}");
    // It is counted as left running: checked last, below.
    let while_left = health.clone();
    // And it is still stalled: its write is still outstanding.
    assert!(
        health.stalled.iter().any(|(partition, _)| *partition == 0),
        "{health:?}"
    );
    if let Ok(outcome) = call.wait_timeout(Duration::ZERO) {
        assert!(
            !matches!(outcome, Outcome::Accepted { .. }),
            "a command that was never durable was acknowledged: {outcome:?}"
        );
    }

    // Once the disk answers, the thread left behind ends, and health says
    // so: no thread is left running, and the partition is no longer
    // stalled. That it was left is still told.
    gate.open();
    gate.wait_empty();
    wait_left_ended(&handle);
    let health = handle.health();
    assert!(health.stalled.is_empty(), "still stalled: {health:?}");
    assert!(
        health
            .stopped
            .iter()
            .any(|(partition, reason)| *partition == 0
                && reason.contains("left running at shutdown")),
        "{health:?}"
    );
    assert_eq!(while_left.left_running, 1, "{while_left:?}");
    assert!(!while_left.is_ok(), "{while_left:?}");
}

#[test]
fn a_shutdown_leaves_behind_a_partition_whose_log_never_answers() {
    a_shutdown_leaves_behind_a_partition_whose_disk_never_answers(false);
}

#[test]
fn a_shutdown_leaves_behind_a_replica_whose_disk_thread_never_answers() {
    a_shutdown_leaves_behind_a_partition_whose_disk_never_answers(true);
}

/// Partition 0's stalls so far.
fn stalls(handle: &Handle<Ledger>) -> u64 {
    handle.stats_snapshot(0).unwrap().stalls
}

/// Waits until health shows partition 0 stalled, which must be no sooner
/// than `STALL_AFTER` after `began`, before its write was begun, and no
/// later than that and a tick, with some slack. Returns how long after
/// `began` it was shown.
fn wait_stalled(handle: &Handle<Ledger>, began: Instant) -> Duration {
    loop {
        let health = handle.health();
        let since = began.elapsed();
        if let Some(&(_, waited)) = health.stalled.iter().find(|(p, _)| *p == 0) {
            assert!(since >= STALL_AFTER, "stalled after only {since:?}");
            assert!(
                waited >= STALL_AFTER && waited <= since,
                "it says it waited {waited:?}, {since:?} after the command"
            );
            assert!(!health.is_ok(), "{health:?}");
            return since;
        }
        assert!(health.is_ok(), "{health:?}");
        let bound = STALL_AFTER + tick(STALL_AFTER) + SLACK;
        assert!(since < bound, "not stalled after {since:?}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A write-and-sync of the simulated disk that never ends: the partition
/// is shown stalled once `stall_after` has passed, and within a tick of it,
/// counts the stall once however long it lasts, acknowledges nothing, and
/// shuts down within its grace and the margin.
#[test]
fn a_write_that_never_ends_is_one_stall_and_is_never_acknowledged() {
    let disk = disk();
    let runtime = start(disk.dir("data"), false);
    let handle = runtime.handle();
    assert_eq!(deposit(&handle, "a", 1), 1);
    assert!(handle.health().is_ok());
    assert_eq!(stalls(&handle), 0);

    disk.hang_next_write_syncs_in("data/p0000/log", 1);
    let began = Instant::now();
    let call = handle.command_once("a", IdemKey(2), Command::Deposit(1));
    let seen = wait_stalled(&handle, began);
    println!("stalled after {seen:?}, for a stall_after of {STALL_AFTER:?}");
    assert_eq!(disk.hung(), 1);
    assert_eq!(stalls(&handle), 1);
    std::thread::sleep(4 * tick(STALL_AFTER));
    assert_eq!(stalls(&handle), 1, "one stall counted more than once");
    assert!(
        !call.is_ready(),
        "a command that is not durable was answered"
    );

    let took = shut_down(runtime, &Arc::new(Gate::default()));
    println!("shut down in {took:?}, for a grace of {GRACE:?}");
    assert!(took >= GRACE, "the shutdown gave the disk only {took:?}");
    if let Ok(outcome) = call.wait_timeout(PATIENCE) {
        assert!(
            !matches!(outcome, Outcome::Accepted { .. }),
            "a command that was never durable was acknowledged: {outcome:?}"
        );
    }
}

/// The same for a replica: its partition is stalled while its disk thread
/// does not answer, and no longer once it has.
#[test]
fn a_replica_whose_disk_thread_does_not_answer_is_stalled_until_it_does() {
    let disk = disk();
    let gate = Arc::new(Gate::default());
    let _opens = Opens(gate.clone());
    let runtime = start(StuckDir::wrap(disk.dir("data"), &gate, false), true);
    let handle = runtime.handle();
    assert_eq!(deposit(&handle, "a", 1), 1);
    assert_eq!(stalls(&handle), 0);

    gate.shut();
    let began = Instant::now();
    let call = handle.command_once("a", IdemKey(2), Command::Deposit(1));
    let seen = wait_stalled(&handle, began);
    println!("stalled after {seen:?}, for a stall_after of {STALL_AFTER:?}");
    assert_eq!(gate.holding(), 1, "the disk thread is not the one waiting");
    assert_eq!(stalls(&handle), 1);
    std::thread::sleep(4 * tick(STALL_AFTER));
    assert_eq!(stalls(&handle), 1, "one stall counted more than once");
    assert!(
        !call.is_ready(),
        "a command that is not durable was answered"
    );

    // The disk answers: the command is acknowledged, and the stall ends.
    gate.open();
    match call.wait_timeout(PATIENCE) {
        Ok(Outcome::Accepted {
            reply: Balance(2), ..
        }) => {}
        Ok(other) => panic!("expected the deposit to be accepted, got {other:?}"),
        Err(_) => panic!("no answer within {PATIENCE:?} once the disk answered"),
    }
    let start = Instant::now();
    while !handle.health().stalled.is_empty() {
        assert!(start.elapsed() < tick(STALL_AFTER) + SLACK, "still stalled");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(handle.health().is_ok(), "{:?}", handle.health());
    assert_eq!(stalls(&handle), 1);
    runtime.shutdown();
}

/// Writes one after another for several times `stall_after`, each one
/// far shorter: no stall. A `stall_after` of a second leaves a busy machine
/// room for a slow sync; what is shown is that steady writes are not
/// added up.
#[test]
fn writes_one_after_another_for_longer_than_stall_after_are_no_stall() {
    const STALL_AFTER: Duration = Duration::from_secs(1);
    for group in [false, true] {
        let disk = disk();
        let runtime = start_with(
            disk.dir("data"),
            group,
            |cfg| cfg.stall_after = STALL_AFTER,
            None,
        )
        .unwrap();
        let handle = runtime.handle();
        assert_eq!(deposit(&handle, "warm", 1), 1);
        let start = Instant::now();
        let senders: Vec<_> = (0..4)
            .map(|t| {
                let handle = handle.clone();
                std::thread::spawn(move || {
                    let mut n = 0;
                    while start.elapsed() < 3 * STALL_AFTER {
                        n += 1;
                        let idem = (t << 32) + n;
                        deposit(&handle, &format!("k{t}"), idem);
                    }
                    n
                })
            })
            .collect();
        let made: u128 = senders.into_iter().map(|s| s.join().unwrap()).sum();
        assert!(made >= 20, "only {made} writes");
        assert_eq!(stalls(&handle), 0, "group {group}");
        assert!(handle.health().is_ok(), "{:?}", handle.health());
        runtime.shutdown();
    }
}

#[test]
fn stall_after_is_two_seconds_unless_set_and_never_zero() {
    assert_eq!(RuntimeConfig::default().stall_after, Duration::from_secs(2));
    let refused = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|cfg| cfg.stall_after = Duration::ZERO)
        .storage(DirStorage::new(disk().dir("data")))
        .start();
    assert!(matches!(refused, Err(RuntimeError::Config(_))));
}

#[test]
fn a_stall_after_shorter_than_ten_milliseconds_is_refused() {
    let with = |stall_after| {
        Runtime::builder(Ledger)
            .partitions(1)
            .configure(|cfg| cfg.stall_after = stall_after)
            .storage(DirStorage::new(disk().dir("data")))
            .start()
    };
    for short in [Duration::from_nanos(1), Duration::from_micros(9_999)] {
        match with(short) {
            Err(RuntimeError::Config(why)) => assert!(why.contains("stall_after"), "{why}"),
            Err(other) => panic!("expected a bad setting, got {other}"),
            Ok(_) => panic!("a stall_after of {short:?} was taken"),
        }
    }
    with(Duration::from_millis(10)).unwrap().shutdown();
}

/// A second runtime is refused the storage of one that runs, in the same
/// process, and given it once that one has shut down.
#[test]
fn a_runtime_cannot_open_the_storage_of_one_that_runs() {
    let (path, root) = system_dir("in-use");
    let first = start_with(root, false, |c| c.shutdown_grace = PATIENCE, None).unwrap();
    assert_eq!(deposit(&first.handle(), "a", 1), 1);
    for group in [false, true] {
        let again: Arc<dyn Dir> = StdDir::open(&path, StdOptions::default()).unwrap();
        match start_with(again, group, |_| {}, None) {
            Err(RuntimeError::StorageInUse(why)) => println!("refused: {why}"),
            Err(other) => panic!("expected the storage to be in use, got {other}"),
            Ok(_) => panic!("a second runtime opened the storage of one that runs"),
        }
    }
    first.shutdown();
    let again = start_with(
        StdDir::open(&path, StdOptions::default()).unwrap(),
        false,
        |c| c.shutdown_grace = PATIENCE,
        None,
    )
    .unwrap();
    assert_eq!(deposit(&again.handle(), "a", 2), 2);
    again.shutdown();
    std::fs::remove_dir_all(&path).unwrap();
}

/// A directory that cannot hold its lock alone, as a directory of the
/// system on a network file system cannot.
struct Remote(Arc<dyn Dir>);

impl Dir for Remote {
    fn write_unit(&self) -> usize {
        self.0.write_unit()
    }

    fn list(&self) -> io::Result<Vec<String>> {
        self.0.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.0.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.0.open(name)
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.0.create(name)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.0.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.0.rename(from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.0.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.0.subdir(name)
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.0.begin_prepare(name, len)
    }

    fn lock(&self, _: &str) -> io::Result<Option<DirLock>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the directory is on nfs, whose locks may not keep out a process on another machine",
        ))
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        Ok((self.0.lock(name)?, Some("nfs".to_string())))
    }
}

/// A storage whose directory cannot hold its lock alone is refused at the
/// start, with the reason, before anything is written there: a runtime
/// takes no storage that a runtime on another machine might take too.
#[test]
fn a_storage_whose_lock_may_not_keep_out_another_machine_is_refused() {
    for group in [false, true] {
        let disk = disk();
        let root: Arc<dyn Dir> = Arc::new(Remote(disk.dir("data")));
        match start_with(root, group, |_| {}, None) {
            Err(RuntimeError::StorageNotLocal(why)) => assert!(why.contains("nfs"), "{why}"),
            Err(other) => panic!("expected the storage to be refused as not local, got {other}"),
            Ok(_) => panic!("a runtime started on storage it cannot hold alone"),
        }
        assert_eq!(disk.dir("data").list().unwrap(), Vec::<String>::new());
    }
}

/// A storage allowed where its directory's lock may not keep out another
/// machine starts: the lock is taken all the same, so that a second runtime
/// of this process is refused, and the health names the file system for as
/// long as the runtime runs, without making it unhealthy. Not allowed, as
/// by default, it is refused, and the refusal names the setting. On a local
/// file system, allowed or not, there is nothing to name.
#[test]
fn a_storage_allowed_where_its_lock_may_not_keep_out_another_machine_starts_and_says_so() {
    for group in [false, true] {
        let (path, root) = system_dir(if group {
            "not-local-group"
        } else {
            "not-local"
        });
        let remote = || DirStorage::new(Arc::new(Remote(root.clone())));
        assert!(!remote().allow_not_local, "allowed by default");
        match start_on(remote(), group, |_| {}, None) {
            Err(RuntimeError::StorageNotLocal(why)) => {
                assert!(why.contains("nfs"), "{why}");
                assert!(why.contains("allow_not_local"), "{why}");
            }
            Err(other) => panic!("expected the storage to be refused as not local, got {other}"),
            Ok(_) => panic!("a runtime started on storage it cannot hold alone, not allowed to"),
        }

        let runtime = match start_on(remote().allow_not_local(true), group, |_| {}, None) {
            Ok(runtime) => runtime,
            Err(e) => panic!("the runtime did not start on a storage allowed there: {e}"),
        };
        let handle = runtime.handle();
        assert_eq!(deposit(&handle, "a", 1), 1);
        let health = handle.health();
        assert_eq!(
            health.storage_not_local.as_deref(),
            Some("nfs"),
            "{health:?}"
        );
        assert!(health.is_ok(), "{health:?}");
        match start_on(remote().allow_not_local(true), group, |_| {}, None) {
            Err(RuntimeError::StorageInUse(why)) => println!("refused: {why}"),
            Err(other) => panic!("expected the storage to be in use, got {other}"),
            Ok(_) => panic!("two runtimes of one machine hold one storage"),
        }
        assert_eq!(
            handle.health().storage_not_local.as_deref(),
            Some("nfs"),
            "the warning stands"
        );
        runtime.shutdown();

        for allow in [false, true] {
            let storage = DirStorage::new(root.clone()).allow_not_local(allow);
            let runtime = match start_on(storage, group, |_| {}, None) {
                Ok(runtime) => runtime,
                Err(e) => panic!("the runtime did not start on a local storage: {e}"),
            };
            let health = runtime.handle().health();
            assert_eq!(health.storage_not_local, None, "{health:?}");
            runtime.shutdown();
        }
        std::fs::remove_dir_all(&path).unwrap();
    }
}

/// A second runtime of this process is refused a storage the first holds
/// even where the lock's file does not keep it out, as on a file system that
/// lets any close of the file drop its lock: here the file is removed under
/// the lock. Once the first has shut down, a runtime starts there again.
#[test]
fn a_second_runtime_of_this_process_is_kept_out_where_the_lock_file_does_not_keep_it_out() {
    for group in [false, true] {
        let (path, root) = system_dir(if group { "own-group" } else { "own" });
        let remote = || DirStorage::new(Arc::new(Remote(root.clone()))).allow_not_local(true);
        let runtime = match start_on(remote(), group, |c| c.shutdown_grace = PATIENCE, None) {
            Ok(runtime) => runtime,
            Err(e) => panic!("the runtime did not start on a storage allowed there: {e}"),
        };
        assert_eq!(deposit(&runtime.handle(), "a", 1), 1);
        std::fs::remove_file(path.join("lock")).unwrap();
        for second in [remote(), DirStorage::new(root.clone())] {
            match start_on(second, group, |_| {}, None) {
                Err(RuntimeError::StorageInUse(why)) => println!("refused: {why}"),
                Err(other) => panic!("expected the storage to be in use, got {other}"),
                Ok(_) => panic!("two runtimes of one process hold one storage"),
            }
        }
        runtime.shutdown();
        let again = match start_on(remote(), group, |c| c.shutdown_grace = PATIENCE, None) {
            Ok(runtime) => runtime,
            Err(e) => panic!("the runtime did not start once the first had shut down: {e}"),
        };
        assert_eq!(deposit(&again.handle(), "b", 2), 1);
        again.shutdown();
        std::fs::remove_dir_all(&path).unwrap();
    }
}

/// An application's own directory over a directory of the system, which
/// passes on every call the trait requires of it, and only those.
struct AppDir(Arc<dyn Dir>);

impl Dir for AppDir {
    fn write_unit(&self) -> usize {
        self.0.write_unit()
    }

    fn list(&self) -> io::Result<Vec<String>> {
        self.0.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.0.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.0.open(name)
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.0.create(name)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.0.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.0.rename(from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.0.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.0.subdir(name)
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.0.begin_prepare(name, len)
    }

    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.0.lock(name)
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.0.lock_anywhere(name)
    }
}

/// A runtime on an application's own directory, written to what the trait
/// requires, holds the storage's lock through it: a second runtime, on that
/// directory or on the one under it, is refused while the first runs, and
/// one starts there once it has shut down.
#[test]
fn a_runtime_on_an_applications_own_directory_holds_the_storage_through_it() {
    for group in [false, true] {
        let (path, root) = system_dir(if group { "app-group" } else { "app" });
        let app = || -> Arc<dyn Dir> { Arc::new(AppDir(root.clone())) };
        let runtime = start_with(app(), group, |c| c.shutdown_grace = PATIENCE, None).unwrap();
        assert_eq!(deposit(&runtime.handle(), "a", 1), 1);
        for second in [app(), root.clone()] {
            match start_with(second, group, |_| {}, None) {
                Err(RuntimeError::StorageInUse(why)) => println!("refused: {why}"),
                Err(other) => panic!("expected the storage to be in use, got {other}"),
                Ok(_) => panic!("two runtimes hold one storage on an application's own directory"),
            }
        }
        runtime.shutdown();
        let again = start_with(app(), group, |c| c.shutdown_grace = PATIENCE, None).unwrap();
        assert_eq!(deposit(&again.handle(), "b", 2), 1);
        again.shutdown();
        std::fs::remove_dir_all(&path).unwrap();
    }
}

/// A thread a shutdown left running holds the storage until it ends: no
/// runtime opens it meanwhile, and one does once it has ended.
#[test]
fn the_storage_stays_held_until_a_thread_left_at_shutdown_ends() {
    for group in [false, true] {
        let (path, root) = system_dir(if group { "held-group" } else { "held" });
        let gate = Arc::new(Gate::default());
        let _opens = Opens(gate.clone());
        let runtime = start(StuckDir::wrap(root, &gate, false), group);
        let handle = runtime.handle();
        assert_eq!(deposit(&handle, "a", 1), 1);
        gate.shut();
        let _call = handle.command_once("a", IdemKey(2), Command::Deposit(1));
        std::thread::sleep(Duration::from_millis(100));
        shut_down(runtime, &gate);
        let health = handle.health();

        let again = || -> Arc<dyn Dir> { StdDir::open(&path, StdOptions::default()).unwrap() };
        match start_with(again(), group, |_| {}, None) {
            Err(RuntimeError::StorageInUse(why)) => println!("refused: {why}"),
            Err(other) => panic!("expected the storage to be in use, got {other}"),
            Ok(_) => panic!("a runtime opened storage that a thread left at shutdown holds"),
        }
        assert_eq!(health.left_running, 1, "{health:?}");

        gate.open();
        gate.wait_empty();
        wait_left_ended(&handle);
        let runtime = start(again(), group);
        assert!(deposit(&runtime.handle(), "a", 3) >= 2);
        runtime.shutdown();
        std::fs::remove_dir_all(&path).unwrap();
    }
}

/// A replica's disk thread left at shutdown runs the operation it is held
/// in to its end, and none of those queued behind it.
///
/// The engine has one append on its way at a time, so what waits behind
/// the append held is what else the replica gives its disk thread
/// meanwhile; each operation is counted as it ends.
#[test]
fn a_disk_thread_left_at_shutdown_runs_only_the_operation_it_is_held_in() {
    let disk = disk();
    let gate = Arc::new(Gate::default());
    let _opens = Opens(gate.clone());
    let runtime = start(StuckDir::wrap(disk.dir("data"), &gate, false), true);
    let handle = runtime.handle();
    assert_eq!(deposit(&handle, "a", 1), 1);
    let group = || {
        let stats = handle.stats_snapshot(0).unwrap();
        stats.group.expect("a replica")
    };
    let given = || group().hand.disk_given;
    // The operations the disk thread has run to their end.
    let done = || {
        let disk = group().disk;
        disk.appends + disk.others
    };

    gate.shut();
    let mut calls = vec![handle.command_once("k0", IdemKey(10), Command::Deposit(1))];
    let start = Instant::now();
    while gate.holding() == 0 {
        assert!(start.elapsed() < PATIENCE, "the disk thread did not block");
        std::thread::sleep(Duration::from_millis(1));
    }
    let before = given();
    for n in 1..4u64 {
        let key = format!("k{n}");
        calls.push(handle.command_once(
            key.as_str(),
            IdemKey(10 + u128::from(n)),
            Command::Deposit(1),
        ));
        let start = Instant::now();
        while given() < before + n {
            assert!(start.elapsed() < PATIENCE, "the replica gave no operation");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    // The first append holds the disk thread, and others wait behind it.
    assert_eq!(gate.holding(), 1, "the disk thread is not the one waiting");
    // Given, and neither done nor the one held.
    let waiting = given().saturating_sub(done() + 1);
    assert!(
        waiting >= 2,
        "{waiting} operations wait behind the one held: {:?}",
        group()
    );

    shut_down(runtime, &gate);
    let at_shutdown = gate.made();
    let done_at_shutdown = done();
    gate.open();
    gate.wait_empty();
    wait_left_ended(&handle);
    // Time for anything queued to have been run, were it to be.
    std::thread::sleep(Duration::from_millis(200));
    let made = gate.made();
    println!(
        "at the shutdown {at_shutdown:?}, once the thread ended {made:?}; \
         {waiting} waiting, done {done_at_shutdown} then {}; {:?}",
        done(),
        group().disk
    );
    // The one held ends, and no other is run.
    assert_eq!(
        done(),
        done_at_shutdown + 1,
        "an operation queued behind the one held was run after the shutdown gave up"
    );
    // A batch queued would have its own file made and written; the one
    // held writes once more as it ends, the record that says it is whole.
    assert!(
        made.creates == at_shutdown.creates && made.writes <= at_shutdown.writes + 1,
        "an operation queued behind the one held was run after the shutdown gave up"
    );
    assert!(
        made.syncs > at_shutdown.syncs,
        "the operation held did not end"
    );
}

/// A partition's thread left at shutdown in a write-and-sync that blocks,
/// with a command queued behind the one it writes: what the storage was
/// asked before the thread was left and once it had ended, and what health
/// said while it was left and once it had ended.
struct LeftInAWrite {
    disk: SimDisk,
    at_shutdown: Made,
    made: Made,
    while_left: Health,
    ended: Health,
}

fn leave_a_partition_in_a_write() -> LeftInAWrite {
    let disk = disk();
    let gate = Arc::new(Gate::default());
    let _opens = Opens(gate.clone());
    let runtime = start(StuckDir::blocking(disk.dir("data"), &gate), false);
    let handle = runtime.handle();
    assert_eq!(deposit(&handle, "a", 1), 1);

    gate.shut();
    let _held = handle.command_once("a", IdemKey(2), Command::Deposit(1));
    let start = Instant::now();
    while gate.holding() == 0 {
        assert!(start.elapsed() < PATIENCE, "the write never began");
        std::thread::sleep(Duration::from_millis(1));
    }
    let _queued = handle.command_once("b", IdemKey(3), Command::Deposit(1));

    shut_down(runtime, &gate);
    let at_shutdown = gate.made();
    let while_left = handle.health();
    gate.open();
    gate.wait_empty();
    wait_left_ended(&handle);
    std::thread::sleep(Duration::from_millis(200));
    let made = gate.made();
    println!("at the shutdown {at_shutdown:?}, once the thread ended {made:?}");
    LeftInAWrite {
        disk,
        at_shutdown,
        made,
        while_left,
        ended: handle.health(),
    }
}

/// A partition's thread left at shutdown in a write-and-sync that blocks
/// makes that write once the disk answers, and nothing after it: not the
/// mark that says the log was closed in order.
#[test]
fn a_partition_left_at_shutdown_makes_only_the_write_it_is_held_in() {
    let left = leave_a_partition_in_a_write();
    assert_eq!(
        left.made,
        Made {
            writes: left.at_shutdown.writes + 1,
            ..left.at_shutdown
        },
        "the thread left did more than the write it was held in"
    );
    assert!(!left.disk.dir("data/p0000/log").exists("closed").unwrap());
}

/// A thread left at shutdown is counted while it runs, and no longer once
/// it has ended.
#[test]
fn a_thread_left_at_shutdown_is_counted_until_it_ends() {
    let left = leave_a_partition_in_a_write();
    assert_eq!(left.while_left.left_running, 1, "{:?}", left.while_left);
    assert!(!left.while_left.is_ok(), "{:?}", left.while_left);
    assert_eq!(left.ended.left_running, 0, "{:?}", left.ended);
}

/// What a partition left at shutdown says as it ends is told beside that
/// it was left, and does not take its place.
#[test]
fn what_a_partition_left_at_shutdown_says_as_it_ends_is_told_beside_that_it_was_left() {
    let left = leave_a_partition_in_a_write();
    let reason = left
        .ended
        .stopped
        .iter()
        .find(|(partition, _)| *partition == 0)
        .map(|(_, reason)| reason.as_str())
        .unwrap_or_default();
    assert!(
        reason.contains("left running at shutdown") && reason.contains("gave up"),
        "{:?}",
        left.ended
    );
}

/// Hooks whose `after_commit` waits at a gate: the application's code,
/// holding the partition's thread for as long as the gate is shut.
struct HeldHooks(Arc<Gate>);

impl Hooks<Ledger> for HeldHooks {
    const AFTER_COMMIT: bool = true;

    fn after_commit(&mut self, _lsn: Lsn, _key: &[u8], _facts: &[Fact]) {
        self.0.pass();
    }
}

/// A partition's thread left at shutdown in the application's code, an
/// `after_commit` hook that does not return, with a batch built behind the
/// one the hook is told of: once the hook returns, the thread writes
/// nothing more, the batch built included.
#[test]
fn a_partition_left_at_shutdown_in_a_hook_writes_nothing_once_the_hook_returns() {
    let disk = disk();
    let gate = Arc::new(Gate::default());
    let _opens = Opens(gate.clone());
    let hook = Arc::new(Gate::default());
    let _returns = Opens(hook.clone());
    let runtime = {
        let hook = hook.clone();
        Runtime::builder(Ledger)
            .partitions(1)
            .configure(|cfg| {
                cfg.shutdown_grace = GRACE;
                cfg.stall_after = STALL_AFTER;
            })
            .storage(DirStorage::new(StuckDir::wrap(
                disk.dir("data"),
                &gate,
                false,
            )))
            .hooks(move |_| HeldHooks(hook.clone()))
            .start()
            .unwrap()
    };
    let handle = runtime.handle();
    assert_eq!(deposit(&handle, "a", 1), 1);

    // The first batch is held by the disk, and the second is built behind
    // it.
    gate.shut();
    hook.shut();
    let _first = handle.command_once("a", IdemKey(2), Command::Deposit(1));
    let start = Instant::now();
    while gate.held() == 0 {
        assert!(start.elapsed() < PATIENCE, "the first write never began");
        std::thread::sleep(Duration::from_millis(1));
    }
    let _second = handle.command_once("b", IdemKey(3), Command::Deposit(1));
    let waiting = || handle.stats_snapshot(0).unwrap().engine.waiting;
    while waiting() < 2 {
        assert!(
            start.elapsed() < PATIENCE,
            "the second batch was never built"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    // The disk answers once the shutdown has begun: the hook told of the
    // first batch holds the thread past the shutdown's bound.
    let opener = {
        let gate = gate.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            gate.open();
        })
    };
    shut_down(runtime, &gate);
    opener.join().unwrap();
    assert_eq!(hook.holding(), 1, "the thread was not held in the hook");
    let while_left = handle.health();
    assert_eq!(while_left.left_running, 1, "{while_left:?}");
    let at_shutdown = gate.made();

    hook.open();
    hook.wait_empty();
    wait_left_ended(&handle);
    std::thread::sleep(Duration::from_millis(200));
    let made = gate.made();
    println!("at the shutdown {at_shutdown:?}, once the thread ended {made:?}");
    assert_eq!(
        made, at_shutdown,
        "the thread left wrote to the log once the hook it was held in returned"
    );
}

/// A grace too long to be added to a time is waited for as long as it
/// takes, without a panic, whether the runtime is shut down or dropped.
#[test]
fn a_grace_too_long_to_count_is_no_panic() {
    for group in [false, true] {
        for dropped in [false, true] {
            let disk = disk();
            let runtime = start_with(
                disk.dir("data"),
                group,
                |cfg| cfg.shutdown_grace = Duration::MAX,
                None,
            )
            .unwrap();
            let handle = runtime.handle();
            assert_eq!(deposit(&handle, "a", 1), 1);
            let ended = catch_unwind(AssertUnwindSafe(move || {
                if dropped {
                    drop(runtime);
                } else {
                    runtime.shutdown();
                }
            }));
            assert!(
                ended.is_ok(),
                "group {group}, dropped {dropped}: it panicked"
            );
            let health = handle.health();
            assert!(
                health.followers.is_empty() && health.left_running == 0,
                "{health:?}"
            );
        }
    }
}

/// A sink that takes nothing until it is told to go, then takes its time
/// over each record.
struct SlowSink {
    go: Arc<AtomicBool>,
    per_record: Duration,
    at: Lsn,
}

impl Sink for SlowSink {
    fn name(&self) -> &str {
        "slow"
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(self.at)
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        while !self.go.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(self.per_record * batch.len() as u32);
        if let Some(last) = batch.last() {
            self.at = last.lsn;
        }
        Ok(())
    }
}

/// A follower that keeps making progress after partitions that took most
/// of the grace to end is stopped within the shutdown's bound, and so is
/// neither cut loose nor said to be failing.
#[test]
fn a_follower_still_catching_up_ends_within_the_shutdown() {
    const GRACE: Duration = Duration::from_secs(2);
    const DEPOSITS: u64 = 64_000;
    let disk = disk();
    let gate = Arc::new(Gate::default());
    let _opens = Opens(gate.clone());
    let go = Arc::new(AtomicBool::new(false));
    let sink = SlowSink {
        go: go.clone(),
        per_record: Duration::from_micros(60),
        at: Lsn::ZERO,
    };
    let runtime = start_with(
        StuckDir::wrap(disk.dir("data"), &gate, false),
        false,
        |cfg| {
            cfg.shutdown_grace = GRACE;
            cfg.stall_after = Duration::from_secs(10);
        },
        Some(sink),
    )
    .unwrap();
    let handle = runtime.handle();
    let senders: Vec<_> = (0..8u64)
        .map(|t| {
            let handle = handle.clone();
            std::thread::spawn(move || {
                for n in 0..DEPOSITS / 8 {
                    deposit(&handle, &format!("k{t}"), u128::from((t << 32) + n + 1));
                }
            })
        })
        .collect();
    for sender in senders {
        sender.join().unwrap();
    }

    // The partition takes most of the grace to end: its last write is held
    // that long. The sink then has more to take than the rest of it.
    gate.shut();
    let _held = handle.command_once("a", IdemKey(1), Command::Deposit(1));
    std::thread::sleep(Duration::from_millis(100));
    let opener = {
        let gate = gate.clone();
        std::thread::spawn(move || {
            std::thread::sleep(GRACE * 7 / 10);
            gate.open();
        })
    };
    go.store(true, Ordering::SeqCst);
    shut_down(runtime, &gate);
    opener.join().unwrap();
    let health = handle.health();
    assert!(
        health.followers.is_empty(),
        "a follower that was catching up was cut loose: {health:?}"
    );
    assert_eq!(health.left_running, 0, "{health:?}");
}

/// One partition alone, with its data in `root` and hooks whose
/// `after_commit` waits at `hook`; `change` changes the settings after
/// those of these tests, and the log is in segments of `segment` bytes.
fn start_hooked(
    root: Arc<dyn Dir>,
    hook: &Arc<Gate>,
    segment: u64,
    change: impl FnOnce(&mut RuntimeConfig),
) -> Runtime<Ledger> {
    let hook = hook.clone();
    Runtime::builder(Ledger)
        .partitions(1)
        .configure(|cfg| {
            cfg.shutdown_grace = GRACE;
            cfg.stall_after = STALL_AFTER;
            change(cfg);
        })
        .storage(DirStorage::new(root).segment_size(segment))
        .hooks(move |_| HeldHooks(hook.clone()))
        .start()
        .unwrap()
}

/// The files of the directories `dirs` of `disk`, by path, each with what
/// it holds.
fn files(disk: &SimDisk, dirs: &[&str]) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    for path in dirs {
        let dir = disk.dir(path);
        let mut names = dir.list().unwrap();
        names.sort();
        for name in names {
            let file = dir.open(&name).unwrap();
            let mut bytes = vec![0; usize::try_from(file.len().unwrap()).unwrap()];
            let read = file.read_at(0, &mut bytes).unwrap();
            bytes.truncate(read);
            files.push((format!("{path}/{name}"), bytes));
        }
    }
    files
}

/// A follower thread left at shutdown while it releases the log, held in
/// the sync of a segment it has emptied, as on a disk that stalls. Once
/// the shutdown has returned no file of the storage changes, neither when
/// the sync ends nor after: the follower removes no segment, and takes no
/// snapshot as it ends. The partition's own thread ends in time, or is
/// left too, held in a hook.
fn a_follower_left_at_shutdown_changes_no_file(partition_left: bool) {
    let disk = disk();
    let gate = Arc::new(Gate::default());
    let _opens = Opens(gate.clone());
    let hook = Arc::new(Gate::default());
    let _returns = Opens(hook.clone());
    // Segments of the least size, and a snapshot every few records, so
    // that the log is soon released.
    let runtime = start_hooked(
        StuckDir::releasing(disk.dir("data"), &gate),
        &hook,
        4096,
        |cfg| {
            cfg.snapshot_every = 16;
            cfg.follower_threads = 1;
        },
    );
    let handle = runtime.handle();
    assert_eq!(deposit(&handle, "a", 1), 1);

    gate.shut();
    let start = Instant::now();
    let mut idem = 1;
    while gate.holding() == 0 {
        assert!(start.elapsed() < PATIENCE, "the log was never released");
        idem += 1;
        deposit(&handle, "a", idem);
    }
    if partition_left {
        hook.shut();
        let _held = handle.command_once("b", IdemKey(idem + 1), Command::Deposit(1));
        while hook.holding() == 0 {
            assert!(start.elapsed() < PATIENCE, "the hook was never called");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    shut_down(runtime, &gate);
    let health = handle.health();
    assert_eq!(gate.holding(), 1, "the follower is not held in its release");
    let was_left = health
        .stopped
        .iter()
        .any(|(partition, reason)| *partition == 0 && reason.contains("left running at shutdown"));
    assert_eq!(was_left, partition_left, "{health:?}");
    assert!(
        health.followers.iter().any(|(partition, follower, error)| {
            *partition == 0
                && follower == "follower thread"
                && error.contains("left running at shutdown")
        }),
        "{health:?}"
    );
    assert_eq!(
        health.left_running,
        1 + usize::from(partition_left),
        "{health:?}"
    );

    let dirs = ["data", "data/p0000", "data/p0000/log", "data/p0000/snap"];
    let at_shutdown = files(&disk, &dirs);
    hook.open();
    gate.open();
    gate.wait_empty();
    hook.wait_empty();
    wait_left_ended(&handle);
    // Time for what a thread left might do once it has ended its call,
    // were it to do anything.
    std::thread::sleep(Duration::from_millis(200));
    let now = files(&disk, &dirs);
    let names = |files: &[(String, Vec<u8>)]| -> Vec<String> {
        files.iter().map(|(name, _)| name.clone()).collect()
    };
    assert_eq!(
        names(&now),
        names(&at_shutdown),
        "a thread left at shutdown changed the storage's files once the shutdown had returned"
    );
    assert!(
        now == at_shutdown,
        "a thread left at shutdown wrote to the storage once the shutdown had returned"
    );
}

#[test]
fn a_follower_left_alone_at_shutdown_changes_no_file() {
    a_follower_left_at_shutdown_changes_no_file(false);
}

#[test]
fn a_follower_left_at_shutdown_with_its_partition_changes_no_file() {
    a_follower_left_at_shutdown_changes_no_file(true);
}

/// A blob store whose writes wait at a gate while it is shut, and which
/// counts the blobs begun.
struct HeldBlobs {
    inner: Box<dyn BlobStore>,
    gate: Arc<Gate>,
    begun: Arc<AtomicUsize>,
}

impl BlobStore for HeldBlobs {
    fn begin(&mut self) -> Result<BlobWriteId, StoreError> {
        self.begun.fetch_add(1, Ordering::SeqCst);
        self.inner.begin()
    }

    fn write(&mut self, id: BlobWriteId, data: &[u8]) -> Result<(), StoreError> {
        self.gate.pass();
        self.inner.write(id, data)
    }

    fn finish(&mut self, id: BlobWriteId) -> Result<BlobRef, StoreError> {
        self.inner.finish(id)
    }

    fn abort(&mut self, id: BlobWriteId) {
        self.inner.abort(id)
    }

    fn contains(&self, blob: &BlobRef) -> Result<bool, StoreError> {
        self.inner.contains(blob)
    }

    fn read(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError> {
        self.inner.read(blob, offset, buf)
    }
}

/// A blob worker left at shutdown, held in a write its store does not
/// end, is listed in health with the other threads left. The blob queued
/// behind the one it is held in is refused by the shutdown, and is never
/// begun.
#[test]
fn a_blob_worker_left_at_shutdown_is_listed_and_takes_no_other_blob() {
    let gate = Arc::new(Gate::default());
    let _opens = Opens(gate.clone());
    let begun = Arc::new(AtomicUsize::new(0));
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|cfg| {
            cfg.shutdown_grace = GRACE;
            cfg.stall_after = STALL_AFTER;
            cfg.blob_workers = 1;
        })
        .memory()
        .blobs(HeldBlobs {
            inner: Box::new(zr_blob::MemBlobStore::new()),
            gate: gate.clone(),
            begun: begun.clone(),
        })
        .start()
        .unwrap();
    let handle = runtime.handle();

    gate.shut();
    let _held = handle.store_blob(Bytes::from_static(b"held"));
    let start = Instant::now();
    while gate.holding() == 0 {
        assert!(start.elapsed() < PATIENCE, "the blob was never written");
        std::thread::sleep(Duration::from_millis(1));
    }
    let queued = handle.store_blob(Bytes::from_static(b"queued"));
    assert!(!queued.is_ready(), "the blob queued was answered at once");

    shut_down(runtime, &gate);
    let health = handle.health();
    assert_eq!(health.left_running, 1, "{health:?}");
    assert!(
        health
            .blob_workers
            .iter()
            .any(|(worker, said)| *worker == 0 && said.contains("left running at shutdown")),
        "the blob worker left is not listed: {health:?}"
    );
    assert!(!health.is_ok(), "{health:?}");
    match queued.wait_timeout(Duration::ZERO) {
        Ok(Err(refusal)) => assert!(
            matches!(refusal.code, RefusalCode::ShuttingDown),
            "{refusal:?}"
        ),
        Ok(Ok(_)) => panic!("a blob queued behind the worker left was stored"),
        Err(_) => panic!("the blob queued behind the worker left was not answered by the shutdown"),
    }

    gate.open();
    gate.wait_empty();
    wait_left_ended(&handle);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        begun.load(Ordering::SeqCst),
        1,
        "the worker left began another blob once its write ended"
    );
}

/// A write that ends is no longer listed as stalled, though the hook told
/// of it holds the partition's thread: the stall ends with its write, not
/// at the turn after the hook.
#[test]
fn a_stall_ends_with_its_write_while_a_hook_holds_the_thread() {
    let disk = disk();
    let gate = Arc::new(Gate::default());
    let _opens = Opens(gate.clone());
    let hook = Arc::new(Gate::default());
    let _returns = Opens(hook.clone());
    let runtime = start_hooked(
        StuckDir::wrap(disk.dir("data"), &gate, false),
        &hook,
        64 << 20,
        |_| {},
    );
    let handle = runtime.handle();
    assert_eq!(deposit(&handle, "a", 1), 1);

    gate.shut();
    let began = Instant::now();
    let call = handle.command_once("a", IdemKey(2), Command::Deposit(1));
    wait_stalled(&handle, began);
    // The disk answers, and the hook told of the write holds the thread.
    hook.shut();
    gate.open();
    let start = Instant::now();
    while hook.holding() == 0 {
        assert!(
            start.elapsed() < PATIENCE,
            "the hook was never told of the write"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let health = handle.health();
    assert!(
        health.stalled.is_empty(),
        "a write that has ended is listed as stalled: {health:?}"
    );
    assert!(health.is_ok(), "{health:?}");

    hook.open();
    match call.wait_timeout(PATIENCE) {
        Ok(Outcome::Accepted {
            reply: Balance(2), ..
        }) => {}
        Ok(other) => panic!("expected the deposit to be accepted, got {other:?}"),
        Err(_) => panic!("no answer within {PATIENCE:?} once the hook returned"),
    }
    runtime.shutdown();
}

enum GroupNode {
    Waiting(std::collections::VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

struct GroupNet {
    nodes: Mutex<Vec<GroupNode>>,
    cut: Mutex<Vec<bool>>,
}

impl GroupNet {
    fn new(n: usize) -> Arc<GroupNet> {
        Arc::new(GroupNet {
            nodes: Mutex::new(
                (0..n)
                    .map(|_| GroupNode::Waiting(std::collections::VecDeque::new()))
                    .collect(),
            ),
            cut: Mutex::new(vec![false; n]),
        })
    }

    fn links(self: &Arc<GroupNet>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(GroupNetLinks {
            me,
            net: self.clone(),
        })
    }

    fn cut(&self, node: usize, cut: bool) {
        lock(&self.cut)[node] = cut;
    }
}

struct GroupNetLinks {
    me: u16,
    net: Arc<GroupNet>,
}

impl PeerLinks for GroupNetLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        let waiting = {
            let mut nodes = lock(&self.net.nodes);
            let slot = &mut nodes[usize::from(self.me)];
            let GroupNode::Waiting(waiting) =
                std::mem::replace(slot, GroupNode::Running(inbound.clone()))
            else {
                return Err(io::Error::other("started twice"));
            };
            waiting
        };
        for (version, message) in waiting {
            inbound.deliver(version, message);
        }
        Ok(())
    }

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        {
            let cut = lock(&self.net.cut);
            if cut[usize::from(self.me)] || cut.get(usize::from(to)).is_none_or(|&c| c) {
                return false;
            }
        }
        let inbound = {
            let mut nodes = lock(&self.net.nodes);
            match nodes.get_mut(usize::from(to)) {
                Some(GroupNode::Running(inbound)) => inbound.clone(),
                Some(GroupNode::Waiting(waiting)) if waiting.len() < 4096 => {
                    waiting.push_back((version, message));
                    return true;
                }
                _ => return false,
            }
        };
        inbound.deliver(version, message);
        true
    }

    fn stop(&self) {
        lock(&self.net.nodes)[usize::from(self.me)] = GroupNode::Stopped;
    }
}

/// In a 3-replica group, a primary whose log device stalls past `stall_after`
/// steps down without issuing another disk write so the remaining quorum
/// elects a new primary and accepts commands, refuses writes with `NotLeader`
/// without taking the view back while its disk stays wedged, and rejoins the
/// group cleanly once its disk answers again (#169).
#[test]
fn a_stalled_primary_in_a_group_steps_down_without_a_disk_write_and_rejoins_when_its_disk_answers()
{
    let net = GroupNet::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let gates: Vec<Arc<Gate>> = (0..3).map(|_| Arc::new(Gate::default())).collect();
    let _opens: Vec<Opens> = gates.iter().cloned().map(Opens).collect();

    let runtimes: Vec<Runtime<Ledger>> = (0..3)
        .map(|i| {
            let mut cfg = GroupConfig::new(9, i as u16, 3, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = quick;
            Runtime::builder(Ledger)
                .partitions(1)
                .configure(|rc| {
                    rc.shutdown_grace = GRACE;
                    rc.stall_after = STALL_AFTER;
                })
                .storage(DirStorage::new(StuckDir::wrap(
                    disks[i].dir("data"),
                    &gates[i],
                    false,
                )))
                .group(cfg, net.links(i as u16))
                .start()
                .expect("start group replica")
        })
        .collect();
    let handles: Vec<Handle<Ledger>> = runtimes.iter().map(Runtime::handle).collect();

    // Find the initial primary and commit the first deposit.
    let primary = {
        let deadline = Instant::now() + PATIENCE;
        let mut found = None;
        while Instant::now() < deadline && found.is_none() {
            for (i, h) in handles.iter().enumerate() {
                match h
                    .command_once("a", IdemKey(1), Command::Deposit(1))
                    .wait_timeout(PATIENCE)
                    .unwrap_or_else(|_| panic!("initial deposit wait timed out"))
                {
                    Outcome::Accepted {
                        reply: Balance(1), ..
                    } => {
                        found = Some(i);
                        break;
                    }
                    Outcome::Refused(r)
                        if matches!(r.code, RefusalCode::NotLeader | RefusalCode::Overloaded) => {}
                    other => panic!("unexpected initial deposit outcome on replica {i}: {other:?}"),
                }
            }
            if found.is_none() {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        found.expect("3-replica group never elected an initial primary")
    };

    // Wedge the initial primary's log device and trigger a batch write so its
    // disk thread stalls past `STALL_AFTER`.
    gates[primary].shut();
    let began = Instant::now();
    let in_flight = handles[primary].command_once("a", IdemKey(2), Command::Deposit(1));
    wait_stalled(&handles[primary], began);
    assert_eq!(gates[primary].holding(), 1);
    assert_eq!(stalls(&handles[primary]), 1);
    let made_at_stall = gates[primary].made();

    // Within bounded time, the stalled primary must step down (`NotLeader`)
    // without touching disk, and one of the two healthy peers must take over
    // and accept a new command.
    let failover_bound = Duration::from_secs(5);
    let failover_start = Instant::now();
    loop {
        let probe = handles[primary]
            .command_once("a", IdemKey(100), Command::Deposit(1))
            .wait_timeout(PATIENCE)
            .unwrap_or_else(|_| panic!("probe stalled primary timed out"));
        if matches!(&probe, Outcome::Refused(r) if r.code == RefusalCode::NotLeader) {
            break;
        }
        assert!(
            failover_start.elapsed() < failover_bound,
            "stalled primary {primary} never stepped down to NotLeader within {failover_bound:?}; \
             last probe outcome: {probe:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let new_primary = {
        let mut leader = None;
        while failover_start.elapsed() < failover_bound && leader.is_none() {
            for (i, h) in handles.iter().enumerate() {
                if i == primary {
                    continue;
                }
                match h
                    .command_once("a", IdemKey(3), Command::Deposit(1))
                    .wait_timeout(PATIENCE)
                    .unwrap_or_else(|_| panic!("failover command wait timed out"))
                {
                    Outcome::Accepted { .. } => {
                        leader = Some(i);
                        break;
                    }
                    Outcome::Refused(r)
                        if matches!(r.code, RefusalCode::NotLeader | RefusalCode::Overloaded) => {}
                    other => panic!("unexpected failover outcome on replica {i}: {other:?}"),
                }
            }
            if leader.is_none() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        leader.unwrap_or_else(|| {
            panic!("remaining healthy quorum did not fail over within {failover_bound:?}")
        })
    };

    // Across multiple election timeouts while `gates[primary]` remains shut,
    // the stalled node must keep refusing writes with `NotLeader`, never take
    // leadership back, perform zero additional storage mutations, and not halt.
    let hold_check = Duration::from_millis(950);
    let check_start = Instant::now();
    while check_start.elapsed() < hold_check {
        let probe = handles[primary]
            .command_once("a", IdemKey(101), Command::Deposit(1))
            .wait_timeout(PATIENCE)
            .unwrap_or_else(|_| panic!("stalled primary NotLeader check timed out"));
        match probe {
            Outcome::Refused(r) => assert_eq!(
                r.code,
                RefusalCode::NotLeader,
                "stalled primary must refuse with NotLeader: {r:?}"
            ),
            other => {
                panic!("stalled primary accepted or mis-answered write while wedged: {other:?}")
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        gates[primary].made(),
        made_at_stall,
        "stalled primary must not perform storage mutations while its disk is wedged"
    );
    assert!(
        handles[primary].health().stopped.is_empty(),
        "stalled primary must not halt: {:?}",
        handles[primary].health()
    );
    let healthy_out = handles[new_primary]
        .command_once("a", IdemKey(4), Command::Deposit(1))
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("healthy quorum write while old primary wedged timed out"));
    assert!(
        matches!(healthy_out, Outcome::Accepted { .. }),
        "healthy primary {new_primary} lost quorum while stalled node stayed wedged: {healthy_out:?}"
    );

    // Reopen the stalled primary's disk gate: the stall clears, no error stops
    // the partition, and the recovered replica catches up and forms a working
    // quorum with `new_primary` when the third replica is cut off.
    gates[primary].open();
    let _ = in_flight.wait_timeout(PATIENCE);
    let clear_start = Instant::now();
    while !handles[primary].health().stalled.is_empty() {
        assert!(
            clear_start.elapsed() < tick(STALL_AFTER) + SLACK,
            "old primary still stalled after disk answered: {:?}",
            handles[primary].health()
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        handles[primary].health().is_ok(),
        "recovered primary health not ok: {:?}",
        handles[primary].health()
    );

    let other_backup = (0..3)
        .find(|&i| i != primary && i != new_primary)
        .expect("third replica");
    net.cut(other_backup, true);
    let rejoined_balance = deposit(&handles[new_primary], "a", 5);
    assert!(
        rejoined_balance >= 4,
        "expected balance >= 4 after rejoin commit, got {rejoined_balance}"
    );
    net.cut(other_backup, false);

    for rt in runtimes {
        rt.shutdown();
    }
}

#[test]
fn group_start_rejects_invalid_inbox_and_disk_queue_bounds() {
    let start_cfg = |mutate: fn(&mut GroupConfig)| {
        let disk = disk();
        let net = GroupNet::new(1);
        let mut cfg = GroupConfig::new(501, 0, 1, GROUP_SEED);
        cfg.new_group = true;
        cfg.tune = quick;
        mutate(&mut cfg);
        Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disk.dir("data")))
            .group(cfg, net.links(0))
            .start()
    };

    assert!(matches!(
        start_cfg(|c| c.inbox = 0),
        Err(RuntimeError::Config(_))
    ));
    assert!(matches!(
        start_cfg(|c| c.inbox_bytes = 0),
        Err(RuntimeError::Config(_))
    ));
    assert!(matches!(
        start_cfg(|c| c.disk_queue = 0),
        Err(RuntimeError::Config(_))
    ));
    assert!(matches!(
        start_cfg(|c| {
            // Default pipeline=32, fetch_window=24 -> max_disk_ops = 224.
            c.disk_queue = 224;
        }),
        Err(RuntimeError::Config(_))
    ));
    assert!(matches!(
        start_cfg(|c| {
            c.tune = |rc| {
                quick(rc);
                rc.pipeline = 4;
                rc.fetch_window = 2;
                rc.snapshot_window = 2;
            };
            // max_disk_ops = 2*4 + 4*2 + 64 = 80.
            c.disk_queue = 80;
        }),
        Err(RuntimeError::Config(_))
    ));
    assert!(matches!(
        start_cfg(|c| {
            c.tune = |rc| {
                quick(rc);
                rc.pipeline = 9_000;
            };
            // Default disk_queue = 16_384 < 2*9_000 + 4*24 + 64.
        }),
        Err(RuntimeError::Config(_))
    ));
}

#[test]
fn paused_backup_disk_never_overflows_minimum_disk_queue_and_catches_up() {
    fn tuned(c: &mut ReplicaConfig) {
        quick(c);
        c.pipeline = 4;
        c.fetch_window = 2;
        c.snapshot_window = 2;
    }

    let net = GroupNet::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let gates: Vec<Arc<Gate>> = (0..3).map(|_| Arc::new(Gate::default())).collect();
    let _opens: Vec<Opens> = gates.iter().cloned().map(Opens).collect();

    let runtimes: Vec<Runtime<Ledger>> = (0..3)
        .map(|i| {
            let mut cfg = GroupConfig::new(502, i as u16, 3, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = tuned;
            // max_disk_ops = 2*4 + 4*2 + 64 = 80; minimum disk_queue = 80 + 32 = 112.
            cfg.disk_queue = 112;
            Runtime::builder(Ledger)
                .partitions(1)
                .configure(|rc| {
                    rc.shutdown_grace = GRACE;
                })
                .storage(DirStorage::new(StuckDir::wrap(
                    disks[i].dir("data"),
                    &gates[i],
                    false,
                )))
                .group(cfg, net.links(i as u16))
                .start()
                .expect("start group replica with minimum disk_queue")
        })
        .collect();
    let handles: Vec<Handle<Ledger>> = runtimes.iter().map(Runtime::handle).collect();

    let primary = {
        let deadline = Instant::now() + PATIENCE;
        let mut found = None;
        while Instant::now() < deadline && found.is_none() {
            for (i, h) in handles.iter().enumerate() {
                match h
                    .command_once("a", IdemKey(1), Command::Deposit(1))
                    .wait_timeout(PATIENCE)
                    .unwrap_or_else(|_| panic!("initial deposit wait timed out"))
                {
                    Outcome::Accepted {
                        reply: Balance(1), ..
                    } => {
                        found = Some(i);
                        break;
                    }
                    Outcome::Refused(r)
                        if matches!(r.code, RefusalCode::NotLeader | RefusalCode::Overloaded) => {}
                    other => panic!("unexpected initial deposit outcome on replica {i}: {other:?}"),
                }
            }
            if found.is_none() {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        found.expect("3-replica group never elected an initial primary")
    };

    let backup = (primary + 1) % 3;
    gates[backup].shut();

    for seq in 2..=250u128 {
        let bal = deposit(&handles[primary], "a", seq);
        assert_eq!(bal, seq as u64);
    }
    assert!(
        handles[backup].health().stopped.is_empty(),
        "paused backup overflowed disk queue and stopped: {:?}",
        handles[backup].health()
    );

    gates[backup].open();
    // Transfer leadership to backup and verify it serves all 250 committed deposits.
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(
            Instant::now() < deadline,
            "backup {backup} never caught up and took leadership"
        );
        let _ = runtimes[primary].transfer_leadership(0, backup as u16);
        match handles[backup]
            .query("a", Query::Balance)
            .wait_timeout(PATIENCE)
            .unwrap_or_else(|_| panic!("balance query on recovered backup timed out"))
        {
            Outcome::Answer {
                answer: Answer(250),
                ..
            } => break,
            Outcome::Refused(r)
                if matches!(
                    r.code,
                    RefusalCode::NotLeader | RefusalCode::Overloaded | RefusalCode::Unavailable
                ) =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => panic!("unexpected balance query on recovered backup {backup}: {other:?}"),
        }
    }

    for rt in runtimes {
        rt.shutdown();
    }
}
