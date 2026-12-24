//! A partition's thread asleep in its log while a write is on its way is
//! woken by whoever has something for it: no request, and no shutdown,
//! waits for the sleep to end on its own (D406).

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use zero_rs_runtime::{DirStorage, Handle, Outcome, Runtime};
use zr_base::Rng;
use zr_core::{IdemKey, Lsn};
use zr_io::{Dir, Doorbell, Faults, File, IoBuf, Pending, SimClock, SimDisk, StdDir, StdOptions};
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};

/// Far longer than any wake-up takes: a sleep that ran this long would show.
const SLEEP: Duration = Duration::from_secs(30);

/// What a request that waited for a sleep to end would take at least.
const TOO_LONG: Duration = Duration::from_secs(5);

fn accepted(outcome: Outcome<Ledger>) -> u64 {
    match outcome {
        Outcome::Accepted {
            reply: Balance(balance),
            ..
        } => balance,
        other => panic!("expected the command to be accepted, got {other:?}"),
    }
}

fn answer(outcome: Outcome<Ledger>) -> u64 {
    match outcome {
        Outcome::Answer {
            answer: Answer(n), ..
        } => n,
        other => panic!("expected an answer, got {other:?}"),
    }
}

/// A directory whose files hold every asynchronous write begun while `hold`
/// is set: it neither ends nor fails until `hold` is cleared, and the next
/// poll makes it. A thread that waits for a held write waits on its bell,
/// for as long as it is asked, as a ring that watches the bell would.
struct HeldDir {
    inner: Arc<dyn Dir>,
    hold: Arc<AtomicBool>,
}

impl HeldDir {
    fn wrap(inner: Arc<dyn Dir>, hold: &Arc<AtomicBool>) -> Arc<dyn Dir> {
        Arc::new(HeldDir {
            inner,
            hold: hold.clone(),
        })
    }

    fn file(&self, inner: Box<dyn File>) -> Box<dyn File> {
        Box::new(HeldFile {
            inner,
            hold: self.hold.clone(),
            held: None,
        })
    }
}

impl Dir for HeldDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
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
        Ok(HeldDir::wrap(self.inner.subdir(name)?, &self.hold))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(
        &self,
        name: &str,
    ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }
}

struct HeldFile {
    inner: Box<dyn File>,
    hold: Arc<AtomicBool>,
    held: Option<(u64, IoBuf)>,
}

impl File for HeldFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        if self.held.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if self.hold.load(Ordering::SeqCst) {
            self.held = Some((offset, buf));
            return Ok(());
        }
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        if self.held.is_none() {
            return self.inner.poll_write_sync();
        }
        if self.hold.load(Ordering::SeqCst) {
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
        if !self.hold.load(Ordering::SeqCst) {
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

/// A disk in memory whose writes take no time.
fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

/// One partition on `disk`, behind `hold`, that sleeps as long as `SLEEP`
/// when it has nothing to do.
fn held_runtime(disk: &SimDisk, hold: &Arc<AtomicBool>) -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .partitions(1)
        .configure(|cfg| {
            cfg.spin = 200;
            cfg.max_sleep = SLEEP;
            cfg.shutdown_grace = Duration::from_millis(200);
        })
        .storage(DirStorage::new(HeldDir::wrap(disk.dir("data"), hold)))
        .start()
        .unwrap()
}

/// The idempotency key of the partition's first command.
const FIRST: IdemKey = IdemKey(1);

/// Asks the partition something only its thread can answer, and returns how
/// long the answer took. It is the first command again, with its idempotency
/// key: that command is durable, so the thread answers with its stored reply
/// at once, even while a write is held. (The partition's counters are no
/// longer asked of its thread: they are read from what it last published.
/// Nor is a position the partition has not reached: its refusal waits for
/// the write, as an answer does.) An answer that does not come within
/// `TOO_LONG` fails the test rather than hanging it.
fn ask(handle: &Handle<Ledger>) -> Duration {
    let start = Instant::now();
    let outcome = handle
        .command_once("a", FIRST, Command::Deposit(1))
        .wait_timeout(TOO_LONG)
        .unwrap_or_else(|_| panic!("no answer within {TOO_LONG:?}"));
    let took = start.elapsed();
    assert!(
        matches!(
            &outcome,
            Outcome::Accepted {
                reply: Balance(1),
                duplicate: true,
                ..
            }
        ),
        "{outcome:?}"
    );
    took
}

#[test]
fn a_partition_asleep_in_its_log_is_woken_by_every_request() {
    if Doorbell::install().is_none() {
        // No bells here: nothing sleeps in its log.
        return;
    }
    let disk = disk();
    let hold = Arc::new(AtomicBool::new(false));
    let runtime = held_runtime(&disk, &hold);
    let handle = runtime.handle();
    accepted(handle.command_once("a", FIRST, Command::Deposit(1)).wait());
    // From here on the log's write never ends, and the partition's thread,
    // with nothing else to do, sleeps in its log.
    hold.store(true, Ordering::SeqCst);
    let stuck = handle.command("a", Command::Deposit(2));
    let mut rng = Rng::new(7);
    for round in 0..300 {
        // Senders come at every moment of the thread's turn: while it
        // works, as it goes to sleep, and once it sleeps.
        let pause = rng.below(3_000);
        if pause > 0 {
            std::thread::sleep(Duration::from_micros(pause));
        }
        let took = ask(&handle);
        assert!(took < TOO_LONG, "round {round}: an answer took {took:?}");
    }
    // Several senders at once.
    let threads: Vec<_> = (0..4)
        .map(|t| {
            let handle = runtime.handle();
            std::thread::spawn(move || {
                let mut rng = Rng::new(100 + t);
                for _ in 0..100 {
                    std::thread::sleep(Duration::from_micros(rng.below(2_000)));
                    let took = ask(&handle);
                    assert!(took < TOO_LONG, "an answer took {took:?}");
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    let sleeps = handle.sleeps(0);
    assert!(sleeps.in_ring > 100, "{sleeps:?}");
    assert!(sleeps.rung > 100, "{sleeps:?}");
    // Once the write ends, so does the command that waited for it.
    hold.store(false, Ordering::SeqCst);
    ask(&handle);
    assert_eq!(accepted(stuck.wait()), 3);
    assert_eq!(accepted(handle.command("a", Command::Deposit(4)).wait()), 7);
    runtime.shutdown();
}

#[test]
fn shutdown_wakes_a_partition_asleep_in_its_log() {
    if Doorbell::install().is_none() {
        return;
    }
    let disk = disk();
    let hold = Arc::new(AtomicBool::new(false));
    let runtime = held_runtime(&disk, &hold);
    let handle = runtime.handle();
    accepted(handle.command("a", Command::Deposit(1)).wait());
    hold.store(true, Ordering::SeqCst);
    let stuck = handle.command("a", Command::Deposit(2));
    // Until the thread sleeps in its log.
    let start = Instant::now();
    while handle.sleeps(0).in_ring == 0 {
        assert!(
            start.elapsed() < TOO_LONG,
            "the thread never slept in its log"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let start = Instant::now();
    runtime.shutdown();
    let took = start.elapsed();
    assert!(took < TOO_LONG, "shutdown took {took:?}");
    // The write never ended, so the command's fate is unknown.
    assert!(matches!(stuck.wait(), Outcome::Refused(_)));
}

/// Whether this process can use io_uring for a directory's files.
fn uring_here() -> bool {
    let root = std::env::temp_dir().join(format!("zr-wake-probe-{}", std::process::id()));
    let uses = StdDir::open(&root, StdOptions::default())
        .map(|dir| dir.uses_uring())
        .unwrap_or(false);
    let _ = std::fs::remove_dir_all(&root);
    uses
}

/// Deposits from many threads into a runtime on a real directory whose
/// partitions sleep as long as `SLEEP`: every deposit is counted once, and
/// no window of them waits for a sleep to end on its own.
fn deposits_on_a_real_disk(direct_io: bool, bell: bool) {
    let root = std::env::temp_dir().join(format!(
        "zr-wake-deposits-{direct_io}-{bell}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let options = StdOptions {
        direct_io,
        ..StdOptions::default()
    };
    let runtime = Runtime::builder(Ledger)
        .partitions(4)
        .configure(|cfg| {
            cfg.max_sleep = SLEEP;
            cfg.bell = bell;
        })
        .dir_with(&root, options)
        .start()
        .unwrap();
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let handle = runtime.handle();
            std::thread::spawn(move || {
                let key = format!("account-{t}");
                let mut calls = VecDeque::new();
                let mut seen = 0;
                let mut last = Lsn::ZERO;
                // Windows of every size from one, so that partitions are
                // both busy and waiting for each reply.
                let mut rng = Rng::new(t);
                let mut sent = 0;
                while sent < 1_000 {
                    let window = rng.range(1, 33).min(1_000 - sent);
                    for _ in 0..window {
                        calls.push_back(handle.command(key.clone(), Command::Deposit(1)));
                        sent += 1;
                    }
                    let start = Instant::now();
                    for call in calls.drain(..) {
                        let outcome = call.wait();
                        if let Outcome::Accepted { position, .. } = &outcome {
                            assert!(position.lsn > last);
                            last = position.lsn;
                        }
                        seen += 1;
                        assert_eq!(accepted(outcome), seen);
                    }
                    let took = start.elapsed();
                    assert!(took < TOO_LONG, "a window of {window} took {took:?}");
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    let handle = runtime.handle();
    for t in 0..8 {
        let balance = answer(handle.query(format!("account-{t}"), Query::Balance).wait());
        assert_eq!(balance, 1_000);
    }
    let mut in_ring = 0;
    let mut rung = 0;
    for p in 0..4 {
        let stats = handle.stats(p).wait().unwrap();
        assert!(!stats.stopped);
        assert_eq!(stats.durable, stats.assigned);
        in_ring += handle.sleeps(p).in_ring;
        rung += handle.sleeps(p).rung;
    }
    if !bell {
        assert_eq!(
            (in_ring, rung),
            (0, 0),
            "a partition without a bell slept in its log"
        );
    } else if cfg!(target_os = "linux") && uring_here() {
        assert!(in_ring > 0, "no partition slept in its log");
    }
    assert!(runtime.health().is_ok());
    runtime.shutdown();
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn every_deposit_on_a_real_disk_is_counted_once_and_none_waits_for_a_sleep_to_end() {
    deposits_on_a_real_disk(false, true);
}

#[test]
fn every_deposit_written_past_the_page_cache_is_counted_once_and_none_waits_for_a_sleep_to_end() {
    deposits_on_a_real_disk(true, true);
}

#[test]
fn partitions_without_bells_count_every_deposit_once_and_never_sleep_in_their_logs() {
    deposits_on_a_real_disk(false, false);
}
