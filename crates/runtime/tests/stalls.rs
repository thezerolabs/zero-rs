//! A disk that never answers: a partition whose write-and-sync never ends
//! acknowledges nothing more, and a shutdown waits for it no longer than
//! its grace and a margin. A thread that cannot end is left behind, and
//! said to be.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    DirStorage, GroupConfig, Handle, Inbound, Outcome, PeerLinks, ReplicaConfig, Runtime,
};
use zr_core::{IdemKey, RefusalCode};
use zr_io::{Dir, Doorbell, Faults, File, IoBuf, Pending, SimClock, SimDisk};
use zr_testkit::ledger::{Balance, Command, Ledger};

const MS: u64 = 1_000_000;

/// The grace a shutdown gives the disk in these tests.
const GRACE: Duration = Duration::from_secs(1);

/// What a shutdown may take past its grace by design: the margin it gives
/// the threads it stops to end.
const MARGIN: Duration = Duration::from_secs(1);

/// What a busy machine may add to a wait, on top of what is promised.
const SLACK: Duration = Duration::from_secs(3);

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Holds the writes and syncs of the log's files while it is shut, as a
/// device that never answers would, and lets them go when it opens. It
/// counts the threads it holds.
#[derive(Default)]
struct Gate {
    shut: Mutex<bool>,
    opened: Condvar,
    holding: AtomicUsize,
}

impl Gate {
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
/// a file that waits for the kernel does.
struct StuckDir {
    inner: Arc<dyn Dir>,
    gate: Arc<Gate>,
    log: bool,
}

impl StuckDir {
    fn wrap(inner: Arc<dyn Dir>, gate: &Arc<Gate>, log: bool) -> Arc<dyn Dir> {
        Arc::new(StuckDir {
            inner,
            gate: gate.clone(),
            log,
        })
    }

    fn file(&self, inner: Box<dyn File>) -> Box<dyn File> {
        Box::new(StuckFile {
            inner,
            gate: self.gate.clone(),
            log: self.log,
            held: None,
        })
    }
}

impl Dir for StuckDir {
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
        Ok(self.file(self.inner.create(name)?))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        let log = name == "log" || name == "batches";
        Ok(StuckDir::wrap(self.inner.subdir(name)?, &self.gate, log))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }
}

struct StuckFile {
    inner: Box<dyn File>,
    gate: Arc<Gate>,
    log: bool,
    held: Option<(u64, IoBuf)>,
}

impl File for StuckFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        if self.log {
            self.gate.pass();
        }
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        if self.held.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if self.log && self.gate.is_shut() {
            self.held = Some((offset, buf));
            return Ok(());
        }
        self.inner.begin_write_sync(offset, buf)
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

    fn send(&self, _to: u16, _message: Bytes) -> bool {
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

/// One partition, alone or the only replica of a group of one, on a disk
/// behind `gate`.
fn start(disk: &SimDisk, gate: &Arc<Gate>, group: bool) -> Runtime<Ledger> {
    let builder = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|cfg| {
            cfg.shutdown_grace = GRACE;
        })
        .storage(DirStorage::new(StuckDir::wrap(
            disk.dir("data"),
            gate,
            false,
        )));
    let builder = if group {
        let mut cfg = GroupConfig::new(9, 0, 1);
        cfg.new_group = true;
        cfg.tune = quick;
        builder.group(cfg, Arc::new(Alone))
    } else {
        builder
    };
    builder.start().unwrap()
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
    let (done, took) = mpsc::channel();
    let start = Instant::now();
    std::thread::spawn(move || {
        runtime.shutdown();
        let _ = done.send(start.elapsed());
    });
    let bound = GRACE + MARGIN + SLACK;
    match took.recv_timeout(bound) {
        Ok(took) => took,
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
    let runtime = start(&disk, &gate, group);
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
        health.stopped.iter().any(|(partition, _)| *partition == 0),
        "{health:?}"
    );
    if let Ok(outcome) = call.wait_timeout(Duration::ZERO) {
        assert!(
            !matches!(outcome, Outcome::Accepted { .. }),
            "a command that was never durable was acknowledged: {outcome:?}"
        );
    }

    // Once the disk answers, the thread left behind ends.
    gate.open();
    gate.wait_empty();
}

#[test]
fn a_shutdown_leaves_behind_a_partition_whose_log_never_answers() {
    a_shutdown_leaves_behind_a_partition_whose_disk_never_answers(false);
}

#[test]
fn a_shutdown_leaves_behind_a_replica_whose_disk_thread_never_answers() {
    a_shutdown_leaves_behind_a_partition_whose_disk_never_answers(true);
}
