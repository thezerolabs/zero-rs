//! Tests for partition-resident drivers on single-node runtimes:
//! turn order (`N1 -> E -> N2`), pending work, `IN_POLL` wake-ups,
//! helper-thread wake callbacks, `watch_fd` integration, idle-spin polling
//! (`1` in `16`, `0` with `spin = 0`, `1` in `Profile::Latency`), dock
//! try-lock deferral, hand-off and wake-up counters, lent port reuse and
//! loss, panic containment, engine-stop detachment, and group rejection.

#![forbid(unsafe_code)]
#![cfg(unix)]

use std::collections::VecDeque;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    DirStorage, EdgeEvent, EdgePort, GroupConfig, IDLE_POLL_EVERY, Inbound, Origin, Outcome,
    PeerLinks, PollMode, Profile, ReplicaConfig, Resident, ResidentClose, ResidentExit,
    ResidentWaker, Runtime, RuntimeError,
};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, PartitionId,
    Partitioner, QueryCtx, RefusalCode, RoutingSeed,
};
#[cfg(target_os = "linux")]
use zr_io::StdDir;
use zr_io::{Dir, DirLock, Doorbell, Faults, File, IoBuf, Pending, SimClock, SimDisk, StdOptions};
use zr_testkit::ledger::{Balance, Command, Ledger, Query};

const PATIENCE: Duration = Duration::from_secs(10);
const LONG_SLEEP: Duration = Duration::from_secs(30);

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn unique_temp_dir(tag: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("zr-resident-{tag}-{}-{seq}", std::process::id()))
}

fn fast_disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn key_for_partition(partitions: u32, target: PartitionId) -> String {
    let placement = Partitioner::new(partitions, RoutingSeed::NONE);
    for i in 0..10_000u32 {
        let candidate = format!("res-k-{i}");
        if placement.partition_of(candidate.as_bytes()) == target {
            return candidate;
        }
    }
    panic!("could not find key for partition {target}");
}

/// Real OS-descriptor poller built over a `UnixStream` socketpair with zero
/// `unsafe` and zero extra dependencies.
struct PipePoller {
    rx: UnixStream,
}

struct PipeWaker {
    tx: Arc<Mutex<UnixStream>>,
    wakes: Arc<AtomicUsize>,
}

impl PipeWaker {
    fn signal(&self) {
        let mut tx = self.tx.lock().unwrap();
        let _ = tx.write(&[1u8]);
    }
}

impl ResidentWaker for PipeWaker {
    fn wake(&self) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
        self.signal();
    }
}

impl PipePoller {
    fn new() -> (PipePoller, Arc<PipeWaker>) {
        let (rx, tx) = UnixStream::pair().expect("UnixStream::pair");
        rx.set_nonblocking(true).unwrap();
        tx.set_nonblocking(true).unwrap();
        let tx = Arc::new(Mutex::new(tx));
        let waker = Arc::new(PipeWaker {
            tx,
            wakes: Arc::new(AtomicUsize::new(0)),
        });
        (PipePoller { rx }, waker)
    }

    fn fd(&self) -> RawFd {
        self.rx.as_raw_fd()
    }

    fn clone_rx(&self) -> UnixStream {
        self.rx.try_clone().expect("UnixStream::try_clone")
    }

    /// Drains any pending bytes without blocking, returning how many were read.
    fn poll_nonblocking(&mut self) -> usize {
        self.rx.set_nonblocking(true).unwrap();
        let mut total = 0;
        let mut buf = [0u8; 64];
        loop {
            match self.rx.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        total
    }

    /// Waits in the OS kernel on `rx` for at most `timeout`, returning how
    /// many bytes arrived.
    fn wait(&mut self, timeout: Duration) -> usize {
        if timeout.is_zero() {
            return self.poll_nonblocking();
        }
        self.rx.set_nonblocking(false).unwrap();
        let bounded = timeout.max(Duration::from_micros(1));
        self.rx.set_read_timeout(Some(bounded)).unwrap();
        let mut buf = [0u8; 64];
        let mut total: usize = self.rx.read(&mut buf).unwrap_or_default();
        total += self.poll_nonblocking();
        total
    }
}

/// Application that records `decide` calls into a shared event log so tests
/// can verify the exact `N1 -> E -> N2` turn order.
struct TraceApp {
    events: Arc<Mutex<Vec<&'static str>>>,
    panic_on: u64,
}

impl TraceApp {
    fn new(events: Arc<Mutex<Vec<&'static str>>>) -> TraceApp {
        TraceApp {
            events,
            panic_on: u64::MAX,
        }
    }

    fn panicking_on(panic_on: u64) -> TraceApp {
        TraceApp {
            events: Arc::new(Mutex::new(Vec::new())),
            panic_on,
        }
    }
}

impl App for TraceApp {
    type Command = u64;
    type Query = ();
    type Fact = u64;
    type Reply = u64;
    type Answer = u64;
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        state: &u64,
        command: &u64,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u64>,
    ) -> Result<u64, ()> {
        assert_ne!(*command, self.panic_on, "boom in engine decide");
        self.events.lock().unwrap().push("E");
        facts.push(*command);
        Ok(state + command)
    }

    fn apply(&self, state: &mut u64, fact: &u64, _ctx: &mut ApplyCtx<'_>) {
        *state += fact;
    }

    fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
    }

    fn encode_fact(&self, fact: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        bytes
            .try_into()
            .map(u64::from_le_bytes)
            .map(DecodeOutcome::Value)
            .map_err(|_| CodecError::new("expected 8 bytes"))
    }

    fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        self.decode_fact(bytes, ctx)
    }
}

type PendingSends<A> = Arc<Mutex<VecDeque<(u64, u64, String, <A as App>::Command)>>>;
type PendingSubscribes = Arc<Mutex<VecDeque<(u64, u64, String)>>>;
type RecordedAnswers<A> = Arc<Mutex<Vec<(u64, Outcome<A>)>>>;

/// Configurable test resident backed by a lent `EdgePort` and `PipePoller`.
struct TestResident<A: App> {
    port: Option<EdgePort<A>>,
    poller: PipePoller,
    waker: Arc<PipeWaker>,
    pending_sends: PendingSends<A>,
    pending_subscribes: PendingSubscribes,
    answers: RecordedAnswers<A>,
    events: Option<Arc<Mutex<Vec<&'static str>>>>,
    pending_work_turns: Arc<AtomicUsize>,
    poll_log: Option<Arc<Mutex<PollLog>>>,
    dock: Option<Arc<Mutex<Vec<u64>>>>,
    adopted: Arc<Mutex<Vec<u64>>>,
    dock_deferred: bool,
    panic_in_take_in: Arc<AtomicBool>,
    panic_in_hand_out: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
    done: bool,
    return_port_to: Option<Arc<Mutex<Option<EdgePort<A>>>>>,
    abort_sleep_once: Arc<AtomicBool>,
    record_next_mode: Option<Arc<Mutex<Vec<PollMode>>>>,
    record_next_armed: Arc<AtomicBool>,
}

#[derive(Default)]
struct PollLog {
    recording: bool,
    captured: bool,
    modes_before_wait: Vec<PollMode>,
    total_polls: usize,
    total_skips: usize,
    waits: usize,
}

impl<A: App> TestResident<A> {
    fn new(port: EdgePort<A>) -> (TestResident<A>, ResidentFixture<A>) {
        let (poller, waker) = PipePoller::new();
        let pending_sends = Arc::new(Mutex::new(VecDeque::new()));
        let pending_subscribes = Arc::new(Mutex::new(VecDeque::new()));
        let answers = Arc::new(Mutex::new(Vec::new()));
        let pending_work_turns = Arc::new(AtomicUsize::new(0));
        let adopted = Arc::new(Mutex::new(Vec::new()));
        let panic_in_take_in = Arc::new(AtomicBool::new(false));
        let panic_in_hand_out = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let abort_sleep_once = Arc::new(AtomicBool::new(false));
        let record_next_armed = Arc::new(AtomicBool::new(false));
        let fixture = ResidentFixture {
            waker: waker.clone(),
            pending_sends: pending_sends.clone(),
            pending_subscribes: pending_subscribes.clone(),
            answers: answers.clone(),
            pending_work_turns: pending_work_turns.clone(),
            adopted: adopted.clone(),
            panic_in_take_in: panic_in_take_in.clone(),
            panic_in_hand_out: panic_in_hand_out.clone(),
            dropped: dropped.clone(),
            returned_port: Arc::new(Mutex::new(None)),
            abort_sleep_once: abort_sleep_once.clone(),
            record_next_armed: record_next_armed.clone(),
        };
        let resident = TestResident {
            port: Some(port),
            poller,
            waker,
            pending_sends,
            pending_subscribes,
            answers,
            events: None,
            pending_work_turns,
            poll_log: None,
            dock: None,
            adopted,
            dock_deferred: false,
            panic_in_take_in,
            panic_in_hand_out,
            dropped,
            done: false,
            return_port_to: Some(fixture.returned_port.clone()),
            abort_sleep_once,
            record_next_mode: None,
            record_next_armed,
        };
        (resident, fixture)
    }
}

struct ResidentFixture<A: App> {
    waker: Arc<PipeWaker>,
    pending_sends: PendingSends<A>,
    pending_subscribes: PendingSubscribes,
    answers: RecordedAnswers<A>,
    pending_work_turns: Arc<AtomicUsize>,
    adopted: Arc<Mutex<Vec<u64>>>,
    panic_in_take_in: Arc<AtomicBool>,
    panic_in_hand_out: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
    returned_port: Arc<Mutex<Option<EdgePort<A>>>>,
    abort_sleep_once: Arc<AtomicBool>,
    record_next_armed: Arc<AtomicBool>,
}

impl<A: App> ResidentFixture<A> {
    fn queue_command(&self, req: u64, key: impl Into<String>, cmd: A::Command) {
        self.queue_command_on(1, req, key, cmd);
    }

    fn queue_command_on(&self, conn: u64, req: u64, key: impl Into<String>, cmd: A::Command) {
        self.pending_sends
            .lock()
            .unwrap()
            .push_back((conn, req, key.into(), cmd));
    }

    fn queue_subscribe(&self, conn: u64, req: u64, key: impl Into<String>) {
        self.pending_subscribes
            .lock()
            .unwrap()
            .push_back((conn, req, key.into()));
    }

    fn answer_count(&self) -> usize {
        self.answers.lock().unwrap().len()
    }
}

impl<A: App> Drop for TestResident<A> {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl<A: App> Resident for TestResident<A> {
    fn take_in(&mut self, mode: PollMode) -> bool {
        if self.panic_in_take_in.load(Ordering::SeqCst) {
            panic!("boom in resident take_in");
        }
        if self.record_next_armed.swap(false, Ordering::SeqCst)
            && let Some(rec) = &self.record_next_mode
        {
            rec.lock().unwrap().push(mode);
        }
        if let Some(log) = &self.poll_log {
            let mut l = log.lock().unwrap();
            match mode {
                PollMode::Poll => l.total_polls += 1,
                PollMode::SkipPoll => l.total_skips += 1,
            }
            if l.recording && !l.captured {
                l.modes_before_wait.push(mode);
            }
        }
        if mode == PollMode::Poll {
            let _ = self.poller.poll_nonblocking();
        }
        let mut worked = false;
        // Adopt from simulated dock using `try_lock` (never blocking!).
        if let Some(dock) = &self.dock {
            match dock.try_lock() {
                Ok(mut items) => {
                    self.dock_deferred = false;
                    if !items.is_empty() {
                        let drained: Vec<u64> = items.drain(..).collect();
                        self.adopted.lock().unwrap().extend(drained);
                        worked = true;
                    }
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    self.dock_deferred = true;
                }
                Err(std::sync::TryLockError::Poisoned(p)) => {
                    self.dock_deferred = false;
                    let drained: Vec<u64> = p.into_inner().drain(..).collect();
                    if !drained.is_empty() {
                        self.adopted.lock().unwrap().extend(drained);
                        worked = true;
                    }
                }
            }
        }
        let subs: Vec<_> = self.pending_subscribes.lock().unwrap().drain(..).collect();
        if !subs.is_empty() {
            if let Some(port) = self.port.as_mut() {
                for (conn, req, key) in subs {
                    port.subscribe(conn, req, key)
                        .expect("resident port accepted subscribe");
                }
                port.flush();
            }
            worked = true;
        }
        let cmds: Vec<_> = self.pending_sends.lock().unwrap().drain(..).collect();
        if !cmds.is_empty() {
            if let Some(events) = &self.events {
                events.lock().unwrap().push("N1");
            }
            if let Some(port) = self.port.as_mut() {
                for (conn, req, key, cmd) in cmds {
                    port.command(conn, req, Origin::key(key.as_str()), None, cmd)
                        .expect("resident port accepted command");
                }
                port.flush();
            }
            worked = true;
        }
        if self
            .pending_work_turns
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
            && let Some(events) = &self.events
        {
            events.lock().unwrap().push("N1");
        }
        worked
    }

    fn hand_out(&mut self) -> bool {
        if self.panic_in_hand_out.load(Ordering::SeqCst) {
            panic!("boom in resident hand_out");
        }
        let mut worked = false;
        if let Some(port) = self.port.as_mut() {
            while let Some(event) = port.poll() {
                if let EdgeEvent::Outcome {
                    request, outcome, ..
                } = event
                {
                    if let Some(events) = &self.events {
                        events.lock().unwrap().push("N2");
                    }
                    self.answers.lock().unwrap().push((request, outcome));
                    worked = true;
                }
            }
        }
        if worked && let Some(log) = &self.poll_log {
            let mut l = log.lock().unwrap();
            if !l.captured {
                l.recording = true;
                l.modes_before_wait.clear();
            }
        }
        worked
    }

    fn has_pending_work(&self) -> bool {
        self.dock_deferred
            || self.pending_work_turns.load(Ordering::SeqCst) > 0
            || !self.pending_sends.lock().unwrap().is_empty()
            || !self.pending_subscribes.lock().unwrap().is_empty()
    }

    fn sleep(&mut self) -> bool {
        if self.abort_sleep_once.swap(false, Ordering::SeqCst) {
            self.record_next_armed.store(true, Ordering::SeqCst);
            return false;
        }
        let port_clear = self.port.as_mut().is_none_or(EdgePort::sleep);
        port_clear && !self.has_pending_work()
    }

    fn wait(&mut self, timeout: Duration) {
        if let Some(log) = &self.poll_log {
            let mut l = log.lock().unwrap();
            l.waits += 1;
            if l.recording && !l.captured {
                l.captured = true;
            }
        }
        let _ = self.poller.wait(timeout);
    }

    fn awake(&mut self) {
        if let Some(port) = self.port.as_ref() {
            port.awake();
        }
    }

    fn poll_fd(&self) -> Option<RawFd> {
        Some(self.poller.fd())
    }

    fn waker(&self) -> Arc<dyn ResidentWaker> {
        self.waker.clone()
    }

    fn close(&mut self, _how: ResidentClose) {
        if let Some(dest) = &self.return_port_to
            && let Some(port) = self.port.take()
        {
            *dest.lock().unwrap() = Some(port);
        }
        self.done = true;
    }

    fn is_done(&self) -> bool {
        self.done
    }
}

#[test]
fn a_turn_calls_take_in_then_the_engine_then_hand_out_once_each() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let disk = fast_disk();
    let runtime = Runtime::builder(TraceApp::new(events.clone()))
        .partitions(1)
        .configure(|c| c.spin = 0)
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();

    let port = runtime.lend_resident_port(0).unwrap();
    let (mut resident, fix) = TestResident::new(port);
    resident.events = Some(events.clone());
    let handle = runtime.attach_resident(0, Box::new(resident)).unwrap();

    fix.queue_command(1, "k", 7);
    handle.wake();
    wait_for("resident command answer", || fix.answer_count() == 1);

    let seq = events.lock().unwrap().clone();
    assert_eq!(seq, vec!["N1", "E", "N2"], "expected N1 -> E -> N2 order");

    handle.close(ResidentClose::Drain);
    assert_eq!(handle.wait(PATIENCE), Some(ResidentExit::Closed));
    let port = fix.returned_port.lock().unwrap().take().unwrap();
    runtime.return_resident_port(port).unwrap();
    runtime.shutdown();
}

#[test]
fn the_engine_ticks_between_every_two_take_ins_however_much_the_resident_has() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let disk = fast_disk();
    let runtime = Runtime::builder(TraceApp::new(events.clone()))
        .partitions(1)
        .configure(|c| c.spin = 0)
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();

    let port = runtime.lend_resident_port(0).unwrap();
    let (mut resident, fix) = TestResident::new(port);
    resident.events = Some(events.clone());
    // Keep the resident continuously reporting pending work across 60 turns.
    fix.pending_work_turns.store(60, Ordering::SeqCst);
    let rhandle = runtime.attach_resident(0, Box::new(resident)).unwrap();

    // While the resident always has pending work, engine commands still commit
    // promptly because `E` runs between every two `take_in` calls.
    let h = runtime.handle();
    for i in 1..=10u64 {
        let out = h
            .command("k", i)
            .wait_timeout(PATIENCE)
            .ok()
            .expect("call timed out");
        assert!(matches!(out, Outcome::Accepted { .. }), "{out:?}");
    }
    wait_for("pending work turns drained", || {
        fix.pending_work_turns.load(Ordering::SeqCst) == 0
    });

    // Every `E` event is surrounded by turns without starving; at least 10 `E`
    // events ran interleaved with `N1` calls.
    let seq = events.lock().unwrap().clone();
    let e_count = seq.iter().filter(|&&s| s == "E").count();
    let n1_count = seq.iter().filter(|&&s| s == "N1").count();
    assert_eq!(e_count, 10);
    assert!(n1_count >= 10, "seq={seq:?}");

    rhandle.close(ResidentClose::Drain);
    assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
    runtime.shutdown();
}

#[test]
fn a_resident_with_work_left_over_is_called_again_without_a_sleep() {
    let disk = fast_disk();
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.spin = 0;
            c.max_sleep = LONG_SLEEP;
        })
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();

    let port = runtime.lend_resident_port(0).unwrap();
    let (mut resident, fix) = TestResident::new(port);
    let log = Arc::new(Mutex::new(PollLog::default()));
    resident.poll_log = Some(log.clone());
    // 25 turns of pending work where `take_in` and `hand_out` return `false`.
    fix.pending_work_turns.store(25, Ordering::SeqCst);
    let rhandle = runtime.attach_resident(0, Box::new(resident)).unwrap();

    wait_for("25 pending turns finish and then thread sleeps", || {
        fix.pending_work_turns.load(Ordering::SeqCst) == 0 && log.lock().unwrap().waits >= 1
    });

    // While those 25 pending turns ran, `total_polls` reached at least 25
    // before the thread entered `wait` for the first time.
    let l = log.lock().unwrap();
    assert!(l.total_polls >= 25, "polls={}", l.total_polls);
    assert!(runtime.handle().sleeps(0).in_poll >= 1);
    drop(l);

    rhandle.close(ResidentClose::Drain);
    assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
    runtime.shutdown();
}

#[test]
fn a_thread_asleep_in_its_poller_is_woken_by_a_request_from_another_thread() {
    let disk = fast_disk();
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .configure(|c| {
            c.spin = 0;
            c.max_sleep = LONG_SLEEP;
        })
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();

    let k0 = key_for_partition(2, 0);
    let k1 = key_for_partition(2, 1);

    let port0 = runtime.lend_resident_port(0).unwrap();
    let (resident0, fix0) = TestResident::new(port0);
    let rhandle0 = runtime.attach_resident(0, Box::new(resident0)).unwrap();

    // Wait until partition 0 is actually sleeping in `IN_POLL`.
    wait_for("partition 0 sleeps in poller", || {
        runtime.handle().sleeps(0).in_poll >= 1
    });
    let parked_after_attach = runtime.handle().sleeps(0).parked;

    // 1. Requests from another thread wake partition 0 promptly out of `IN_POLL`.
    let handle = runtime.handle();
    for i in 1..=15u64 {
        let start = Instant::now();
        let out = handle
            .command(k0.as_str(), Command::Deposit(1))
            .wait_timeout(PATIENCE)
            .ok()
            .expect("call timed out");
        assert!(
            matches!(
                out,
                Outcome::Accepted {
                    reply: Balance(b), ..
                } if b == i
            ),
            "{out:?}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "command {i} waited for LONG_SLEEP"
        );
    }

    // 2. A forwarded command sent by partition 0's resident to partition 1
    //    wakes partition 0 when partition 1 answers back to partition 0's port.
    fix0.queue_command(42, k1.clone(), Command::Deposit(5));
    rhandle0.wake();
    wait_for("forwarded answer delivered to resident 0", || {
        fix0.answer_count() == 1
    });
    assert!(
        matches!(
            fix0.answers.lock().unwrap()[0],
            (
                42,
                Outcome::Accepted {
                    reply: Balance(5),
                    ..
                }
            )
        ),
        "{:?}",
        fix0.answers.lock().unwrap()
    );

    // Partition 0 never parked while the resident was mounted.
    assert_eq!(
        runtime.handle().sleeps(0).parked,
        parked_after_attach,
        "thread with resident must never park"
    );

    // 3. Shutdown wakes a partition asleep in `IN_POLL` promptly without waiting
    //    out `LONG_SLEEP`. Wake once after sampling `in_poll` so we observe a
    //    fresh entry into `IN_POLL` whether partition 0 already slept after
    //    step 2 or was still finishing that turn.
    let before_in_poll = runtime.handle().sleeps(0).in_poll;
    rhandle0.wake();
    wait_for("partition 0 sleeps again before shutdown", || {
        runtime.handle().sleeps(0).in_poll > before_in_poll
    });
    let start = Instant::now();
    runtime.shutdown();
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "shutdown hung on IN_POLL thread"
    );
    assert_eq!(rhandle0.wait(PATIENCE), Some(ResidentExit::RuntimeShutdown));
}

#[test]
fn a_thread_asleep_in_its_poller_is_woken_when_the_helper_has_finished_its_write() {
    let root = unique_temp_dir("helper-wake");
    let _ = std::fs::remove_dir_all(&root);
    let opts = StdOptions {
        uring: false,
        ..StdOptions::default()
    };
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.spin = 0;
            c.max_sleep = LONG_SLEEP;
            c.bell = false;
        })
        .dir_with(&root, opts)
        .start()
        .unwrap();

    let port = runtime.lend_resident_port(0).unwrap();
    let (resident, fix) = TestResident::new(port);
    let rhandle = runtime.attach_resident(0, Box::new(resident)).unwrap();

    wait_for("partition sleeps in poller", || {
        runtime.handle().sleeps(0).in_poll >= 1
    });
    let parked_before = runtime.handle().sleeps(0).parked;

    // Submit durable commands through the resident's lent port while backed by
    // `StdFile` (`zr-sync` helper thread). Each completion wakes the poller via
    // `set_wake` without parking.
    for req in 1..=5u64 {
        let start = Instant::now();
        fix.queue_command(req, "acct", Command::Deposit(2));
        rhandle.wake();
        wait_for("helper-backed durable command", || {
            fix.answer_count() >= req as usize
        });
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "helper write {req} took too long"
        );
    }
    assert_eq!(runtime.handle().sleeps(0).parked, parked_before);
    wait_for("helper invoked resident waker", || {
        fix.waker.wakes.load(Ordering::SeqCst) >= 5
    });

    rhandle.close(ResidentClose::Drain);
    assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
    runtime.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}

/// Directory wrapper whose files hold asynchronous writes while `hold` is set,
/// verify that `File::watch_fd` received the resident's real poller fd, and
/// genuinely wait in the OS kernel on the watched `UnixStream` socket
/// description so signalling the resident's poller descriptor ends the log wait
/// without parking.
struct HeldWatchDir {
    inner: Arc<dyn Dir>,
    hold: Arc<AtomicBool>,
    in_flight: Arc<AtomicBool>,
    watch_rx: Arc<Mutex<Option<UnixStream>>>,
    saw_fd: Arc<Mutex<Option<RawFd>>>,
}

impl HeldWatchDir {
    fn wrap(
        inner: Arc<dyn Dir>,
        hold: Arc<AtomicBool>,
        in_flight: Arc<AtomicBool>,
        watch_rx: Arc<Mutex<Option<UnixStream>>>,
        saw_fd: Arc<Mutex<Option<RawFd>>>,
    ) -> Arc<dyn Dir> {
        Arc::new(HeldWatchDir {
            inner,
            hold,
            in_flight,
            watch_rx,
            saw_fd,
        })
    }
}

impl Dir for HeldWatchDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(Box::new(HeldWatchFile {
            inner: self.inner.open(name)?,
            hold: self.hold.clone(),
            in_flight: self.in_flight.clone(),
            held: None,
            watch_fd: None,
            watch_rx: self.watch_rx.clone(),
            saw_fd: self.saw_fd.clone(),
        }))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(Box::new(HeldWatchFile {
            inner: self.inner.create(name)?,
            hold: self.hold.clone(),
            in_flight: self.in_flight.clone(),
            held: None,
            watch_fd: None,
            watch_rx: self.watch_rx.clone(),
            saw_fd: self.saw_fd.clone(),
        }))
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

    fn begin_sync(&self) -> Box<dyn Pending> {
        self.inner.begin_sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(HeldWatchDir::wrap(
            self.inner.subdir(name)?,
            self.hold.clone(),
            self.in_flight.clone(),
            self.watch_rx.clone(),
            self.saw_fd.clone(),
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

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

struct HeldWatchFile {
    inner: Box<dyn File>,
    hold: Arc<AtomicBool>,
    in_flight: Arc<AtomicBool>,
    held: Option<(u64, IoBuf)>,
    watch_fd: Option<RawFd>,
    watch_rx: Arc<Mutex<Option<UnixStream>>>,
    saw_fd: Arc<Mutex<Option<RawFd>>>,
}

impl File for HeldWatchFile {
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
            self.in_flight.store(true, Ordering::SeqCst);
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
        self.in_flight.store(false, Ordering::SeqCst);
        let res = self
            .inner
            .write_at(offset, &buf)
            .and_then(|()| self.inner.sync());
        Some((buf, res))
    }

    fn wait_write_sync(&mut self, timeout: Duration) {
        if self.held.is_none() {
            return self.inner.wait_write_sync(timeout);
        }
        if !self.hold.load(Ordering::SeqCst) {
            return;
        }
        if self.watch_fd.is_some()
            && let Some(rx) = self.watch_rx.lock().unwrap().as_mut()
        {
            rx.set_nonblocking(false).unwrap();
            let bounded = timeout.max(Duration::from_micros(1));
            rx.set_read_timeout(Some(bounded)).unwrap();
            let mut buf = [0u8; 64];
            let _ = rx.read(&mut buf);
            rx.set_nonblocking(true).unwrap();
            return;
        }
        if let Some(bell) = Doorbell::current() {
            bell.wait(timeout);
        } else {
            std::thread::park_timeout(timeout);
        }
    }

    fn wait_ends_on_bell(&self) -> bool {
        self.held.is_some() && (self.watch_fd.is_some() || Doorbell::current().is_some())
    }

    fn watch_fd(&mut self, fd: Option<RawFd>) -> bool {
        self.watch_fd = fd;
        if let Some(fd) = fd {
            *self.saw_fd.lock().unwrap() = Some(fd);
        }
        fd.is_some()
    }
}

#[test]
fn a_thread_asleep_in_its_log_is_woken_by_its_residents_descriptor() {
    let disk = fast_disk();
    let hold = Arc::new(AtomicBool::new(false));
    let in_flight = Arc::new(AtomicBool::new(false));
    let watch_rx = Arc::new(Mutex::new(None));
    let saw_fd = Arc::new(Mutex::new(None));
    let dir = HeldWatchDir::wrap(
        disk.dir("data"),
        hold.clone(),
        in_flight.clone(),
        watch_rx.clone(),
        saw_fd.clone(),
    );
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.spin = 0;
            c.max_sleep = LONG_SLEEP;
            c.shutdown_grace = Duration::from_millis(200);
        })
        .storage(DirStorage::new(dir))
        .start()
        .unwrap();

    // Commit one idempotent command first so the active WAL segment is open.
    let h = runtime.handle();
    assert!(matches!(
        h.command_once("a", IdemKey(1), Command::Deposit(1))
            .wait_timeout(PATIENCE)
            .ok()
            .expect("call timed out"),
        Outcome::Accepted {
            reply: Balance(1),
            ..
        }
    ));

    let port = runtime.lend_resident_port(0).unwrap();
    let (resident, fix) = TestResident::new(port);
    let expected_fd = resident.poller.fd();
    *watch_rx.lock().unwrap() = Some(resident.poller.clone_rx());
    let rhandle = runtime.attach_resident(0, Box::new(resident)).unwrap();

    wait_for("File::watch_fd received resident poll_fd", || {
        *saw_fd.lock().unwrap() == Some(expected_fd)
    });
    let parked_after_attach = h.sleeps(0).parked;

    // Hold the next write in flight so the partition thread enters `IN_RING`
    // and calls `engine.wait(LONG_SLEEP)` on the watched descriptor.
    hold.store(true, Ordering::SeqCst);
    let stuck = h.command("a", Command::Deposit(1));
    wait_for("partition sleeps in log (IN_RING)", || {
        h.sleeps(0).in_ring >= 1
    });

    // Signalling the resident's real OS poller descriptor wakes `wait_write_sync`
    // directly through the socketpair and runs `take_in(Poll)` without waiting
    // out `LONG_SLEEP` and without parking.
    let start = Instant::now();
    fix.queue_command(9, "a", Command::Deposit(1));
    fix.waker.signal();
    wait_for("woken out of IN_RING by watched descriptor", || {
        h.sleeps(0).in_ring >= 2 && fix.pending_sends.lock().unwrap().is_empty()
    });
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "log wait did not wake on watched descriptor"
    );
    assert_eq!(
        h.sleeps(0).parked,
        parked_after_attach,
        "thread with mounted resident must never park"
    );

    // Release the held write and wake the log wait so everything commits.
    hold.store(false, Ordering::SeqCst);
    fix.waker.signal();
    assert!(matches!(
        stuck.wait_timeout(PATIENCE).ok().expect("call timed out"),
        Outcome::Accepted { .. }
    ));
    wait_for("resident command committed", || fix.answer_count() == 1);
    assert_eq!(h.sleeps(0).parked, parked_after_attach);

    rhandle.close(ResidentClose::Drain);
    assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
    runtime.shutdown();

    // On Linux with real `io_uring`, also verify a real `StdDir` mounts
    // `poll_fd` cleanly and serves durable commands with zero parks.
    #[cfg(target_os = "linux")]
    {
        let root = unique_temp_dir("uring-live");
        let _ = std::fs::remove_dir_all(&root);
        let probe = StdDir::open(&root, StdOptions::default());
        let has_uring = probe.as_ref().is_ok_and(|dir| dir.uses_uring());
        drop(probe);
        let _ = std::fs::remove_dir_all(&root);
        if has_uring {
            let rt = Runtime::builder(Ledger)
                .partitions(1)
                .configure(|c| {
                    c.spin = 0;
                    c.max_sleep = LONG_SLEEP;
                })
                .dir_with(&root, StdOptions::default())
                .start()
                .unwrap();
            let port = rt.lend_resident_port(0).unwrap();
            let (resident, fix) = TestResident::new(port);
            let rh = rt.attach_resident(0, Box::new(resident)).unwrap();
            wait_for("uring resident entered IN_POLL", || {
                rt.handle().sleeps(0).in_poll >= 1
            });
            let parked_before = rt.handle().sleeps(0).parked;
            fix.queue_command(1, "u", Command::Deposit(4));
            rh.wake();
            wait_for("uring resident durable commit", || fix.answer_count() == 1);
            assert_eq!(
                rt.handle().sleeps(0).parked,
                parked_before,
                "io_uring resident must never park"
            );
            rh.close(ResidentClose::Drain);
            assert_eq!(rh.wait(PATIENCE), Some(ResidentExit::Closed));
            rt.shutdown();
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}

#[test]
fn an_idle_thread_asks_its_residents_poller_once_in_sixteen_idle_turns_and_sleeps_after_spin_of_them()
 {
    let disk = fast_disk();
    let spin: u32 = IDLE_POLL_EVERY * 4; // 64 idle turns -> 4 idle polls, 60 skips.
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.spin = spin;
            c.max_sleep = LONG_SLEEP;
        })
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();

    let port = runtime.lend_resident_port(0).unwrap();
    let (mut resident, fix) = TestResident::new(port);
    let log = Arc::new(Mutex::new(PollLog::default()));
    resident.poll_log = Some(log.clone());
    let rhandle = runtime.attach_resident(0, Box::new(resident)).unwrap();

    // Send one command so `hand_out` finishes work (`idle = 0`) and begins
    // recording the clean spin sequence right up to the first `wait()`.
    fix.queue_command(1, "k", Command::Deposit(1));
    rhandle.wake();
    wait_for("spin poll sequence captured", || {
        log.lock().unwrap().captured
    });

    let modes = log.lock().unwrap().modes_before_wait.clone();
    // Initial idle-discovering turn (`idle = 0`: Poll) + `spin` idle spin turns
    // (`idle = 1..=64`: Poll every 16th turn, SkipPoll otherwise).
    assert_eq!(
        modes.len(),
        (spin + 1) as usize,
        "expected 1 initial + {spin} spin turns, got {}",
        modes.len()
    );
    assert_eq!(modes[0], PollMode::Poll);
    let mut idle_polls = 0usize;
    let mut idle_skips = 0usize;
    for (idx, mode) in modes.iter().enumerate().skip(1) {
        let expected = if (idx as u32).is_multiple_of(IDLE_POLL_EVERY) {
            idle_polls += 1;
            PollMode::Poll
        } else {
            idle_skips += 1;
            PollMode::SkipPoll
        };
        assert_eq!(*mode, expected, "idle turn {idx}: {modes:?}");
    }
    assert_eq!(idle_polls, 4);
    assert_eq!(idle_skips, 60);
    assert!(runtime.handle().sleeps(0).in_poll >= 1);

    rhandle.close(ResidentClose::Drain);
    assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
    runtime.shutdown();
}

#[test]
fn with_spin_zero_a_thread_with_a_resident_sleeps_in_its_poller_at_once() {
    let disk = fast_disk();
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.spin = 0;
            c.max_sleep = LONG_SLEEP;
        })
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();

    let port = runtime.lend_resident_port(0).unwrap();
    let (mut resident, fix) = TestResident::new(port);
    let log = Arc::new(Mutex::new(PollLog::default()));
    resident.poll_log = Some(log.clone());
    let rhandle = runtime.attach_resident(0, Box::new(resident)).unwrap();

    fix.queue_command(1, "k", Command::Deposit(1));
    rhandle.wake();
    wait_for("spin=0 captured", || log.lock().unwrap().captured);

    let modes = log.lock().unwrap().modes_before_wait.clone();
    // With `spin = 0`, zero idle spin turns happen: one idle check (`Poll`),
    // then straight into `Resident::wait`.
    assert_eq!(modes, vec![PollMode::Poll]);
    assert!(runtime.handle().sleeps(0).in_poll >= 1);

    rhandle.close(ResidentClose::Drain);
    assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
    runtime.shutdown();
}

#[test]
fn latency_profile_polls_on_every_turn_and_never_sleeps() {
    let Some(first) = zr_io::thread::allowed_cores()
        .filter(|cores| cores.len() >= 2)
        .and_then(|cores| cores.iter().next())
    else {
        return;
    };
    let disk = fast_disk();
    let runtime = Runtime::builder(Ledger)
        .profile(Profile::Latency)
        .partitions(1)
        .configure(|c| {
            c.pin_from = Some(first);
        })
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();

    let port = runtime.lend_resident_port(0).unwrap();
    let (mut resident, fix) = TestResident::new(port);
    let log = Arc::new(Mutex::new(PollLog::default()));
    resident.poll_log = Some(log.clone());
    let rhandle = runtime.attach_resident(0, Box::new(resident)).unwrap();

    fix.queue_command(1, "k", Command::Deposit(1));
    rhandle.wake();
    wait_for("latency profile polled many turns", || {
        fix.answer_count() == 1 && log.lock().unwrap().total_polls >= 40
    });

    let l = log.lock().unwrap();
    assert_eq!(l.total_skips, 0, "latency profile must poll every turn");
    assert_eq!(l.waits, 0, "latency profile must never sleep");
    assert_eq!(runtime.handle().sleeps(0).in_poll, 0);
    assert_eq!(runtime.handle().sleeps(0).parked, 0);
    drop(l);

    rhandle.close(ResidentClose::Drain);
    assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
    runtime.shutdown();
}

#[test]
fn a_resident_that_finds_the_docks_lock_held_adopts_in_its_next_turn_and_does_not_wait() {
    let disk = fast_disk();
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.spin = 0;
            c.max_sleep = LONG_SLEEP;
        })
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();

    let dock = Arc::new(Mutex::new(Vec::new()));
    let port = runtime.lend_resident_port(0).unwrap();
    let (mut resident, fix) = TestResident::new(port);
    resident.dock = Some(dock.clone());
    let rhandle = runtime.attach_resident(0, Box::new(resident)).unwrap();

    // Hold the dock's mutex on this thread while pushing a command to the
    // engine: the partition thread must NOT block on the dock lock, must keep
    // serving engine commands, and must adopt the docked connection as soon as
    // the lock is released.
    let mut guard = dock.lock().unwrap();
    guard.push(77);
    rhandle.wake();
    let out = runtime
        .handle()
        .command("a", Command::Deposit(3))
        .wait_timeout(PATIENCE)
        .ok()
        .expect("call timed out");
    assert!(matches!(
        out,
        Outcome::Accepted {
            reply: Balance(3),
            ..
        }
    ));
    assert!(fix.adopted.lock().unwrap().is_empty());

    // Release the dock lock without even issuing a new wake: because the
    // resident reported `has_pending_work() == true` while deferred, the very
    // next turn adopts connection 77 immediately.
    drop(guard);
    wait_for("resident adopts deferred connection", || {
        *fix.adopted.lock().unwrap() == vec![77]
    });

    rhandle.close(ResidentClose::Drain);
    assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
    runtime.shutdown();
}

#[test]
fn a_request_and_its_answer_on_a_residents_own_port_count_no_hand_off_and_no_wake_up() {
    let disk = fast_disk();
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .configure(|c| {
            c.spin = 0;
            c.max_sleep = LONG_SLEEP;
        })
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();

    let k0 = key_for_partition(2, 0);
    let k1 = key_for_partition(2, 1);

    // Part 1: Resident on partition 0 sends 10 commands to partition 0 over
    // its lent port -> 0 hand-offs and 0 wake-ups!
    let lent = runtime.lend_resident_port(0).unwrap();
    let (resident, fix) = TestResident::new(lent);
    let rhandle = runtime.attach_resident(0, Box::new(resident)).unwrap();

    let n = 10u64;
    for req in 1..=n {
        fix.queue_command(req, k0.clone(), Command::Deposit(1));
        rhandle.wake();
        wait_for("same-partition resident answer", || {
            fix.answer_count() >= req as usize
        });
    }

    rhandle.close(ResidentClose::Drain);
    assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
    let lent = fix.returned_port.lock().unwrap().take().unwrap();
    let same_part = lent.path_counts();
    assert_eq!(
        same_part.request_handoffs, 0,
        "same-partition resident must count 0 request hand-offs: {same_part:?}"
    );
    assert_eq!(
        same_part.answer_handoffs, 0,
        "same-partition resident must count 0 answer hand-offs: {same_part:?}"
    );
    assert_eq!(
        same_part.partition_wakeups, 0,
        "same-partition resident must count 0 partition wake-ups: {same_part:?}"
    );
    assert_eq!(
        same_part.edge_wakeups, 0,
        "same-partition resident must count 0 edge wake-ups: {same_part:?}"
    );
    assert_eq!(same_part.total_handoffs(), 0);
    assert_eq!(same_part.total_wakeups(), 0);
    let p0_local = runtime.handle().path_counts(0);
    assert_eq!(p0_local.request_handoffs, 0, "{p0_local:?}");
    assert_eq!(p0_local.answer_handoffs, 0, "{p0_local:?}");
    assert_eq!(p0_local.edge_wakeups, 0, "{p0_local:?}");

    // Part 2: Re-attach with the same lent port and forward 1 command to
    // partition 1 -> counts 2 hand-offs (1 request + 1 answer).
    let (resident2, fix2) = TestResident::new(lent);
    let rhandle2 = runtime.attach_resident(0, Box::new(resident2)).unwrap();
    fix2.queue_command(100, k1.clone(), Command::Deposit(2));
    rhandle2.wake();
    wait_for("cross-partition forwarded answer", || {
        fix2.answer_count() == 1
    });
    rhandle2.close(ResidentClose::Drain);
    assert_eq!(rhandle2.wait(PATIENCE), Some(ResidentExit::Closed));
    let lent2 = fix2.returned_port.lock().unwrap().take().unwrap();
    let forwarded = lent2.path_counts();
    assert_eq!(forwarded.request_handoffs, 1, "{forwarded:?}");
    assert_eq!(forwarded.answer_handoffs, 1, "{forwarded:?}");
    assert_eq!(forwarded.total_handoffs(), 2, "{forwarded:?}");
    let p1_fwd = runtime.handle().path_counts(1);
    assert_eq!(p1_fwd.request_handoffs, 1, "{p1_fwd:?}");
    assert_eq!(p1_fwd.answer_handoffs, 1, "{p1_fwd:?}");
    assert_eq!(p1_fwd.total_handoffs(), 2, "{p1_fwd:?}");
    runtime.return_resident_port(lent2).unwrap();

    // Part 3: Ordinary edge port sending N sequential commands from another
    // thread -> exact 2 hand-offs per command and at most 2 wake-ups per command.
    let notify_sig = Arc::new((Mutex::new(false), Condvar::new()));
    let ns = notify_sig.clone();
    let mut ordinary = runtime
        .edge(move || {
            let mut flag = ns.0.lock().unwrap();
            *flag = true;
            ns.1.notify_all();
        })
        .unwrap();
    assert_eq!(ordinary.resident_partition(), None);

    for req in 1..=n {
        ordinary
            .command(1, req, Origin::key(k0.as_str()), None, Command::Deposit(1))
            .unwrap();
        ordinary.flush();
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(EdgeEvent::Outcome { request, .. }) = ordinary.poll() {
                assert_eq!(request, req);
                break;
            }
            if ordinary.sleep() {
                let mut flag = notify_sig.0.lock().unwrap();
                while !*flag {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    assert!(!rem.is_zero(), "ordinary edge timed out on req {req}");
                    flag = notify_sig.1.wait_timeout(flag, rem).unwrap().0;
                }
                *flag = false;
                ordinary.awake();
            }
        }
    }
    let handle = runtime.handle();
    runtime.shutdown();

    let ord = ordinary.path_counts();
    assert_eq!(ord.request_handoffs, n, "{ord:?}");
    assert_eq!(ord.answer_handoffs, n, "{ord:?}");
    assert_eq!(ord.total_handoffs(), 2 * n, "{ord:?}");
    assert!(
        ord.partition_wakeups <= n && ord.edge_wakeups <= n,
        "at most 2 wake-ups per command: {ord:?}"
    );
    assert!(
        ord.total_wakeups() >= 1 && ord.total_wakeups() <= 2 * n,
        "expected between 1 and {} wake-ups: {ord:?}",
        2 * n
    );
    let p0_after = handle.path_counts(0);
    assert_eq!(p0_after.request_handoffs, n, "{p0_after:?}");
    assert_eq!(p0_after.answer_handoffs, n, "{p0_after:?}");
    assert_eq!(p0_after.total_handoffs(), 2 * n, "{p0_after:?}");
    assert_eq!(p0_after.edge_wakeups, ord.edge_wakeups, "{p0_after:?}");

    drop(ordinary);
}

#[test]
fn lent_resident_port_reuses_same_id_on_return_and_is_lost_on_drop() {
    let disk = fast_disk();
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();

    let remaining_initial = runtime.edge_ports_remaining();
    let port1 = runtime.lend_resident_port(0).unwrap();
    let id1 = port1.id();
    assert_eq!(port1.resident_partition(), Some(0));
    assert_eq!(runtime.edge_ports_remaining(), remaining_initial - 1);

    // Already lent -> refused.
    assert!(matches!(
        runtime.lend_resident_port(0),
        Err(RuntimeError::Config(_))
    ));

    // Clean return and re-lend reuses the exact same port id without consuming
    // another slot from `max_edges`.
    runtime.return_resident_port(port1).unwrap();
    let port2 = runtime.lend_resident_port(0).unwrap();
    assert_eq!(port2.id(), id1);
    assert_eq!(runtime.edge_ports_remaining(), remaining_initial - 1);

    // Dropping a lent port without returning marks it permanently lost.
    drop(port2);
    assert!(matches!(
        runtime.lend_resident_port(0),
        Err(RuntimeError::Config(_))
    ));

    // Ordinary edge ports cannot be returned as resident ports.
    let ordinary = runtime.edge(|| {}).unwrap();
    assert!(matches!(
        runtime.return_resident_port(ordinary),
        Err(RuntimeError::Config(_))
    ));

    runtime.shutdown();
}

#[test]
fn a_resident_that_panics_is_dropped_and_the_partition_goes_on() {
    let disk = fast_disk();
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .configure(|c| c.spin = 0)
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();

    let k0 = key_for_partition(2, 0);
    let k1 = key_for_partition(2, 1);

    let port0 = runtime.lend_resident_port(0).unwrap();
    let (resident0, fix0) = TestResident::new(port0);
    let rhandle0 = runtime.attach_resident(0, Box::new(resident0)).unwrap();

    // Trigger a panic inside `take_in` on partition 0.
    fix0.panic_in_take_in.store(true, Ordering::SeqCst);
    rhandle0.wake();

    let exit0 = rhandle0
        .wait(PATIENCE)
        .expect("resident 0 detached on panic");
    match exit0 {
        ResidentExit::Panicked(why) => assert!(why.contains("boom in resident take_in"), "{why}"),
        other => panic!("expected Panicked, got {other:?}"),
    }
    assert!(fix0.dropped.load(Ordering::SeqCst));
    // Lent port dropped with the panicked resident is permanently lost.
    assert!(matches!(
        runtime.lend_resident_port(0),
        Err(RuntimeError::Config(_))
    ));

    // Trigger a panic inside `hand_out` on partition 1.
    let port1 = runtime.lend_resident_port(1).unwrap();
    let (resident1, fix1) = TestResident::new(port1);
    let rhandle1 = runtime.attach_resident(1, Box::new(resident1)).unwrap();
    fix1.panic_in_hand_out.store(true, Ordering::SeqCst);
    rhandle1.wake();

    let exit1 = rhandle1
        .wait(PATIENCE)
        .expect("resident 1 detached on panic");
    match exit1 {
        ResidentExit::Panicked(why) => {
            assert!(why.contains("boom in resident hand_out"), "{why}");
        }
        other => panic!("expected Panicked, got {other:?}"),
    }
    assert!(fix1.dropped.load(Ordering::SeqCst));
    assert!(matches!(
        runtime.lend_resident_port(1),
        Err(RuntimeError::Config(_))
    ));

    // Both partition engines are completely unharmed and continue serving.
    assert!(runtime.health().stopped.is_empty());
    let out0 = runtime
        .handle()
        .command(k0.as_str(), Command::Deposit(9))
        .wait_timeout(PATIENCE)
        .ok()
        .expect("call timed out");
    assert!(matches!(
        out0,
        Outcome::Accepted {
            reply: Balance(9),
            ..
        }
    ));
    let out1 = runtime
        .handle()
        .command(k1.as_str(), Command::Deposit(4))
        .wait_timeout(PATIENCE)
        .ok()
        .expect("call timed out");
    assert!(matches!(
        out1,
        Outcome::Accepted {
            reply: Balance(4),
            ..
        }
    ));

    // Ordinary edges also continue serving normally.
    let mut edge = runtime.edge(|| {}).unwrap();
    edge.command(1, 1, Origin::key(k0.as_str()), None, Command::Deposit(1))
        .unwrap();
    edge.flush();
    let mut got = None;
    wait_for("edge answer after resident panic", || {
        if let Some(EdgeEvent::Outcome { outcome, .. }) = edge.poll() {
            got = Some(outcome);
            true
        } else {
            false
        }
    });
    assert!(matches!(
        got,
        Some(Outcome::Accepted {
            reply: Balance(10),
            ..
        })
    ));
    drop(edge);
    runtime.shutdown();
}

#[test]
fn a_partition_whose_engine_stopped_has_no_resident() {
    let disk = fast_disk();
    let runtime = Runtime::builder(TraceApp::panicking_on(13))
        .partitions(1)
        .configure(|c| c.spin = 0)
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();

    let port = runtime.lend_resident_port(0).unwrap();
    let (resident, fix) = TestResident::new(port);
    let rhandle = runtime.attach_resident(0, Box::new(resident)).unwrap();

    // Panic the engine's `decide` -> engine halts and detaches the resident.
    let outcome = runtime
        .handle()
        .command("a", 13)
        .wait_timeout(PATIENCE)
        .ok()
        .expect("call timed out");
    assert!(
        outcome
            .refusal()
            .is_some_and(|r| r.code == RefusalCode::Internal || r.code == RefusalCode::Stopped),
        "{outcome:?}"
    );
    assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::EngineStopped));
    assert!(fix.dropped.load(Ordering::SeqCst));

    // A stopped partition refuses both new resident ports and new residents.
    let (poller, waker) = PipePoller::new();
    struct NoopResident {
        _poller: PipePoller,
        waker: Arc<PipeWaker>,
    }
    impl Resident for NoopResident {
        fn take_in(&mut self, _: PollMode) -> bool {
            false
        }
        fn hand_out(&mut self) -> bool {
            false
        }
        fn has_pending_work(&self) -> bool {
            false
        }
        fn sleep(&mut self) -> bool {
            true
        }
        fn wait(&mut self, timeout: Duration) {
            std::thread::sleep(timeout.min(Duration::from_millis(1)));
        }
        fn awake(&mut self) {}
        fn waker(&self) -> Arc<dyn ResidentWaker> {
            self.waker.clone()
        }
        fn close(&mut self, _: ResidentClose) {}
        fn is_done(&self) -> bool {
            true
        }
    }
    assert!(matches!(
        runtime.attach_resident(
            0,
            Box::new(NoopResident {
                _poller: poller,
                waker
            })
        ),
        Err(RuntimeError::Config(_))
    ));
    assert!(matches!(
        runtime.lend_resident_port(0),
        Err(RuntimeError::Config(_))
    ));
    runtime.shutdown();
}

#[test]
fn a_runtime_of_groups_lends_no_resident_port() {
    struct NoPeers;
    impl PeerLinks for NoPeers {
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

    fn quick(c: &mut ReplicaConfig) {
        c.heartbeat = 20_000_000;
        c.election_timeout = 300_000_000;
        c.request_timeout = 50_000_000;
    }

    let disk = fast_disk();
    let mut cfg = GroupConfig::new(7, 0, 1, RoutingSeed::NONE);
    cfg.new_group = true;
    cfg.tune = quick;
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(disk.dir("node")))
        .group(cfg, Arc::new(NoPeers))
        .start()
        .unwrap();

    assert!(matches!(
        runtime.lend_resident_port(0),
        Err(RuntimeError::Config(_))
    ));
    let (poller, waker) = PipePoller::new();
    struct Dummy {
        _poller: PipePoller,
        waker: Arc<PipeWaker>,
    }
    impl Resident for Dummy {
        fn take_in(&mut self, _: PollMode) -> bool {
            false
        }
        fn hand_out(&mut self) -> bool {
            false
        }
        fn has_pending_work(&self) -> bool {
            false
        }
        fn sleep(&mut self) -> bool {
            true
        }
        fn wait(&mut self, _: Duration) {}
        fn awake(&mut self) {}
        fn waker(&self) -> Arc<dyn ResidentWaker> {
            self.waker.clone()
        }
        fn close(&mut self, _: ResidentClose) {}
        fn is_done(&self) -> bool {
            true
        }
    }
    assert!(matches!(
        runtime.attach_resident(
            0,
            Box::new(Dummy {
                _poller: poller,
                waker
            })
        ),
        Err(RuntimeError::Config(_))
    ));
    runtime.shutdown();
}

#[test]
fn in_poll_zero_lost_wakeup_stress() {
    let disk = fast_disk();
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.spin = 0;
            c.max_sleep = Duration::from_secs(10);
        })
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();

    let port = runtime.lend_resident_port(0).unwrap();
    let (resident, fix) = TestResident::new(port);
    let rhandle = runtime.attach_resident(0, Box::new(resident)).unwrap();

    wait_for("initial IN_POLL sleep", || {
        runtime.handle().sleeps(0).in_poll >= 1
    });

    // Two concurrent caller threads + one dock-waking resident caller firing
    // interleaved requests across `AWAKE <-> IN_POLL` transitions.
    let h1 = runtime.handle();
    let h2 = runtime.handle();
    let t1 = std::thread::spawn(move || {
        for _ in 0..80u64 {
            let out = h1
                .command("a", Command::Deposit(1))
                .wait_timeout(PATIENCE)
                .ok()
                .expect("call timed out");
            assert!(matches!(out, Outcome::Accepted { .. }), "{out:?}");
        }
    });
    let t2 = std::thread::spawn(move || {
        for _ in 0..80u64 {
            let out = h2
                .query("a", Query::Balance)
                .wait_timeout(PATIENCE)
                .ok()
                .expect("call timed out");
            assert!(matches!(out, Outcome::Answer { .. }), "{out:?}");
        }
    });
    let wake = rhandle.partition_wake();
    let t3 = std::thread::spawn(move || {
        for req in 1..=40u64 {
            fix.queue_command(req, "a", Command::Deposit(1));
            wake.wake();
            wait_for("stress resident answer", || {
                fix.answer_count() >= req as usize
            });
        }
        fix
    });

    t1.join().unwrap();
    t2.join().unwrap();
    let fix = t3.join().unwrap();

    let final_bal = runtime
        .handle()
        .query("a", Query::Balance)
        .wait_timeout(PATIENCE)
        .ok()
        .expect("call timed out");
    assert!(
        matches!(
            final_bal,
            Outcome::Answer {
                answer: zr_testkit::ledger::Answer(120),
                ..
            }
        ),
        "{final_bal:?}"
    );
    assert_eq!(fix.answer_count(), 40);

    rhandle.close(ResidentClose::Drain);
    assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
    runtime.shutdown();
}

/// Directory wrapper whose files report `wait_ends_on_bell() == true` while a
/// write is held, refuse `watch_fd()` (`false`), and park in `wait_write_sync`
/// so a resident thread that mistakenly entered `IN_RING` would hang.
struct BellOnlyDir {
    inner: Arc<dyn Dir>,
    hold: Arc<AtomicBool>,
    in_flight: Arc<AtomicBool>,
    entered_wait: Arc<AtomicBool>,
}

impl BellOnlyDir {
    fn wrap(
        inner: Arc<dyn Dir>,
        hold: Arc<AtomicBool>,
        in_flight: Arc<AtomicBool>,
        entered_wait: Arc<AtomicBool>,
    ) -> Arc<dyn Dir> {
        Arc::new(BellOnlyDir {
            inner,
            hold,
            in_flight,
            entered_wait,
        })
    }
}

impl Dir for BellOnlyDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(Box::new(BellOnlyFile {
            inner: self.inner.open(name)?,
            hold: self.hold.clone(),
            in_flight: self.in_flight.clone(),
            entered_wait: self.entered_wait.clone(),
            held: None,
        }))
    }
    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(Box::new(BellOnlyFile {
            inner: self.inner.create(name)?,
            hold: self.hold.clone(),
            in_flight: self.in_flight.clone(),
            entered_wait: self.entered_wait.clone(),
            held: None,
        }))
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
        Ok(BellOnlyDir::wrap(
            self.inner.subdir(name)?,
            self.hold.clone(),
            self.in_flight.clone(),
            self.entered_wait.clone(),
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
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

struct BellOnlyFile {
    inner: Box<dyn File>,
    hold: Arc<AtomicBool>,
    in_flight: Arc<AtomicBool>,
    entered_wait: Arc<AtomicBool>,
    held: Option<(u64, IoBuf)>,
}

impl File for BellOnlyFile {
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
            self.in_flight.store(true, Ordering::SeqCst);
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
        self.in_flight.store(false, Ordering::SeqCst);
        let res = self
            .inner
            .write_at(offset, &buf)
            .and_then(|()| self.inner.sync());
        Some((buf, res))
    }
    fn wait_write_sync(&mut self, timeout: Duration) {
        self.entered_wait.store(true, Ordering::SeqCst);
        std::thread::park_timeout(timeout);
    }
    fn wait_ends_on_bell(&self) -> bool {
        self.held.is_some()
    }
    fn watch_fd(&mut self, _fd: Option<RawFd>) -> bool {
        false
    }
}

#[test]
fn a_log_that_does_not_watch_the_residents_descriptor_never_enters_in_ring_even_with_a_bell() {
    let disk = fast_disk();
    let hold = Arc::new(AtomicBool::new(false));
    let in_flight = Arc::new(AtomicBool::new(false));
    let entered_wait = Arc::new(AtomicBool::new(false));
    let dir = BellOnlyDir::wrap(
        disk.dir("data"),
        hold.clone(),
        in_flight.clone(),
        entered_wait.clone(),
    );
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.spin = 0;
            c.max_sleep = LONG_SLEEP;
            c.shutdown_grace = Duration::from_millis(200);
        })
        .storage(DirStorage::new(dir))
        .start()
        .unwrap();

    let h = runtime.handle();
    let port = runtime.lend_resident_port(0).unwrap();
    let (resident, fix) = TestResident::new(port);
    let rhandle = runtime.attach_resident(0, Box::new(resident)).unwrap();
    wait_for("resident entered IN_POLL", || h.sleeps(0).in_poll >= 1);
    let parked_after_attach = h.sleeps(0).parked;

    // Hold the next write so `wait_ends_on_bell() == true` while `watch_fd() == false`.
    // The partition thread must stay in `IN_POLL` (bounded by `FLIGHT_NAP`), never
    // enter `IN_RING`, and never call `BellOnlyFile::wait_write_sync`.
    hold.store(true, Ordering::SeqCst);
    let stuck = h.command("a", Command::Deposit(1));
    wait_for("write held in flight", || in_flight.load(Ordering::SeqCst));
    let in_poll_while_held = h.sleeps(0).in_poll;
    wait_for("partition slept in IN_POLL while write held", || {
        h.sleeps(0).in_poll > in_poll_while_held
    });
    assert_eq!(h.sleeps(0).in_ring, 0, "must never enter IN_RING");
    assert_eq!(h.sleeps(0).parked, parked_after_attach, "must never park");
    assert!(
        !entered_wait.load(Ordering::SeqCst),
        "must not call engine.wait when watch_fd returned false"
    );

    // Resident wakes promptly while the write is still held (nowhere near LONG_SLEEP).
    let start = Instant::now();
    fix.queue_command(7, "a", Command::Deposit(2));
    rhandle.wake();
    wait_for("resident drained queued command while write held", || {
        fix.pending_sends.lock().unwrap().is_empty()
    });
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "resident wake was delayed by max_sleep"
    );
    assert_eq!(h.sleeps(0).in_ring, 0);
    assert!(!entered_wait.load(Ordering::SeqCst));

    // Release the held write and verify both commands commit.
    hold.store(false, Ordering::SeqCst);
    assert!(matches!(
        stuck.wait_timeout(PATIENCE).ok().expect("call timed out"),
        Outcome::Accepted { .. }
    ));
    wait_for("resident command committed", || fix.answer_count() == 1);
    assert_eq!(h.sleeps(0).in_ring, 0);
    assert_eq!(h.sleeps(0).parked, parked_after_attach);

    rhandle.close(ResidentClose::Drain);
    assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
    runtime.shutdown();
}

#[test]
fn non_multiple_spin_waking_from_ring_or_aborted_sleep_polls_immediately() {
    for spin in [1u32, 5u32] {
        let disk = fast_disk();
        let hold = Arc::new(AtomicBool::new(false));
        let in_flight = Arc::new(AtomicBool::new(false));
        let watch_rx = Arc::new(Mutex::new(None));
        let saw_fd = Arc::new(Mutex::new(None));
        let dir = HeldWatchDir::wrap(
            disk.dir("data"),
            hold.clone(),
            in_flight.clone(),
            watch_rx.clone(),
            saw_fd.clone(),
        );
        let runtime = Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c| {
                c.spin = spin;
                c.max_sleep = LONG_SLEEP;
                c.shutdown_grace = Duration::from_millis(200);
            })
            .storage(DirStorage::new(dir))
            .start()
            .unwrap();

        let h = runtime.handle();
        assert!(matches!(
            h.command("a", Command::Deposit(1))
                .wait_timeout(PATIENCE)
                .ok()
                .expect("call timed out"),
            Outcome::Accepted { .. }
        ));

        let port = runtime.lend_resident_port(0).unwrap();
        let (mut resident, fix) = TestResident::new(port);
        let expected_fd = resident.poller.fd();
        let recorded = Arc::new(Mutex::new(Vec::new()));
        resident.record_next_mode = Some(recorded.clone());
        *watch_rx.lock().unwrap() = Some(resident.poller.clone_rx());
        let rhandle = runtime.attach_resident(0, Box::new(resident)).unwrap();
        wait_for("watch_fd installed", || {
            *saw_fd.lock().unwrap() == Some(expected_fd)
        });

        // Case A: waking from `engine.wait` (`IN_RING`) when `idle == spin`
        // (neither 1 nor 5 is a multiple of 16) must pass `PollMode::Poll` on
        // the immediately following `take_in`.
        hold.store(true, Ordering::SeqCst);
        let stuck = h.command("a", Command::Deposit(1));
        wait_for("entered IN_RING", || h.sleeps(0).in_ring >= 1);
        recorded.lock().unwrap().clear();
        fix.record_next_armed.store(true, Ordering::SeqCst);
        fix.waker.signal();
        wait_for("post-ring take_in mode recorded", || {
            !recorded.lock().unwrap().is_empty()
        });
        assert_eq!(
            recorded.lock().unwrap()[0],
            PollMode::Poll,
            "spin={spin}: first take_in after engine.wait must Poll"
        );
        hold.store(false, Ordering::SeqCst);
        fix.waker.signal();
        assert!(matches!(
            stuck.wait_timeout(PATIENCE).ok().expect("call timed out"),
            Outcome::Accepted { .. }
        ));

        // Case B: an aborted sleep at `idle == spin` (`Resident::sleep` returns
        // `false`) must also pass `PollMode::Poll` on the immediately following
        // `take_in` rather than stalling at `SkipPoll`.
        recorded.lock().unwrap().clear();
        fix.abort_sleep_once.store(true, Ordering::SeqCst);
        assert!(matches!(
            h.command("a", Command::Deposit(1))
                .wait_timeout(PATIENCE)
                .ok()
                .expect("call timed out"),
            Outcome::Accepted { .. }
        ));
        wait_for("post-aborted-sleep take_in mode recorded", || {
            !recorded.lock().unwrap().is_empty()
        });
        assert_eq!(
            recorded.lock().unwrap()[0],
            PollMode::Poll,
            "spin={spin}: first take_in after aborted sleep must Poll"
        );

        rhandle.close(ResidentClose::Drain);
        assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
        runtime.shutdown();
    }
}

#[test]
fn re_lent_resident_port_filters_stale_answers_and_drops_orphaned_subscriptions() {
    let disk = fast_disk();
    let hold = Arc::new(AtomicBool::new(false));
    let in_flight = Arc::new(AtomicBool::new(false));
    let watch_rx = Arc::new(Mutex::new(None));
    let saw_fd = Arc::new(Mutex::new(None));
    let dir = HeldWatchDir::wrap(
        disk.dir("data"),
        hold.clone(),
        in_flight.clone(),
        watch_rx.clone(),
        saw_fd.clone(),
    );
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.spin = 0;
            c.max_sleep = LONG_SLEEP;
            c.shutdown_grace = Duration::from_millis(200);
        })
        .storage(DirStorage::new(dir))
        .start()
        .unwrap();

    let h = runtime.handle();
    // Commit one command first so the active WAL segment is open.
    assert!(matches!(
        h.command("warmup", Command::Deposit(1))
            .wait_timeout(PATIENCE)
            .ok()
            .expect("call timed out"),
        Outcome::Accepted { .. }
    ));

    // Resident 1 (generation 0): opens a subscription on (conn=7, req=1, "acct")
    // and starts a command on (conn=7, req=2, "acct", Deposit(10)) while the
    // log write is held, then detaches and returns the port WITHOUT waiting for
    // the answer or unsubscribing.
    let port1 = runtime.lend_resident_port(0).unwrap();
    let port_id = port1.id();
    let (resident1, fix1) = TestResident::new(port1);
    *watch_rx.lock().unwrap() = Some(resident1.poller.clone_rx());
    let rhandle1 = runtime.attach_resident(0, Box::new(resident1)).unwrap();

    fix1.queue_subscribe(7, 1, "acct");
    rhandle1.wake();
    wait_for("gen-0 subscription active", || {
        fix1.answers
            .lock()
            .unwrap()
            .iter()
            .any(|(req, out)| *req == 1 && matches!(out, Outcome::Subscribed { .. }))
    });

    hold.store(true, Ordering::SeqCst);
    fix1.queue_command_on(7, 2, "acct", Command::Deposit(10));
    rhandle1.wake();
    wait_for("gen-0 command held in flight", || {
        in_flight.load(Ordering::SeqCst)
    });

    rhandle1.close(ResidentClose::Drain);
    fix1.waker.signal();
    assert_eq!(rhandle1.wait(PATIENCE), Some(ResidentExit::Closed));
    let port1 = fix1.returned_port.lock().unwrap().take().unwrap();
    runtime.return_resident_port(port1).unwrap();

    // Resident 2 (generation 1): re-lends the exact same port id, releases the
    // held write so gen-0's answer (Balance(10)) and gen-0's push ("deposited 10")
    // arrive on the port, then issues a new subscription and command under the
    // EXACT SAME (conn=7, req=1) and (conn=7, req=2).
    let port2 = runtime.lend_resident_port(0).unwrap();
    assert_eq!(port2.id(), port_id, "must reuse same port id");
    let (resident2, fix2) = TestResident::new(port2);
    *watch_rx.lock().unwrap() = Some(resident2.poller.clone_rx());
    let rhandle2 = runtime.attach_resident(0, Box::new(resident2)).unwrap();

    hold.store(false, Ordering::SeqCst);
    rhandle2.wake();
    fix2.waker.signal();
    wait_for("gen-0 held write committed", || {
        !in_flight.load(Ordering::SeqCst)
    });

    fix2.queue_subscribe(7, 1, "acct");
    fix2.queue_command_on(7, 2, "acct", Command::Deposit(5));
    rhandle2.wake();
    wait_for("gen-1 subscribe and command answered", || {
        let answers = fix2.answers.lock().unwrap();
        let has_sub = answers
            .iter()
            .any(|(req, out)| *req == 1 && matches!(out, Outcome::Subscribed { .. }));
        let has_cmd = answers.iter().any(|(req, out)| {
            *req == 2
                && matches!(
                    out,
                    Outcome::Accepted {
                        reply: Balance(15),
                        ..
                    }
                )
        });
        has_sub && has_cmd
    });

    // Trigger one more publish on "acct" and verify gen-0's orphaned
    // subscription was dropped while gen-1's subscription still delivers once.
    assert!(matches!(
        h.command("acct", Command::Deposit(1))
            .wait_timeout(PATIENCE)
            .ok()
            .expect("call timed out"),
        Outcome::Accepted {
            reply: Balance(16),
            ..
        }
    ));
    wait_for(
        "gen-1 received live push and gen-0 subscription was dropped",
        || {
            let has_push = fix2.answers.lock().unwrap().iter().any(|(req, out)| {
                *req == 1
                    && matches!(out, Outcome::Push { body, .. } if body.as_ref() == b"deposited 1")
            });
            let subs = h.stats_snapshot(0).map_or(0, |s| s.engine.subscriptions);
            has_push && subs == 1
        },
    );

    let seen = fix2.answers.lock().unwrap();
    assert!(
        !seen.iter().any(|(_, out)| matches!(
            out,
            Outcome::Accepted {
                reply: Balance(10),
                ..
            }
        )),
        "stale gen-0 answer leaked to gen-1: {seen:?}"
    );
    assert!(
        !seen.iter().any(
            |(_, out)| matches!(out, Outcome::Push { body, .. } if body.as_ref() == b"deposited 10")
        ),
        "stale gen-0 subscription push leaked to gen-1: {seen:?}"
    );
    let deposit1_pushes = seen
        .iter()
        .filter(|(req, out)| {
            *req == 1
                && matches!(out, Outcome::Push { body, .. } if body.as_ref() == b"deposited 1")
        })
        .count();
    assert_eq!(deposit1_pushes, 1, "expected exactly 1 live push: {seen:?}");
    drop(seen);

    rhandle2.close(ResidentClose::Drain);
    assert_eq!(rhandle2.wait(PATIENCE), Some(ResidentExit::Closed));
    let port2 = fix2.returned_port.lock().unwrap().take().unwrap();
    runtime.return_resident_port(port2).unwrap();
    runtime.shutdown();
}

#[test]
fn resident_port_sleep_with_unflushed_same_partition_send_does_not_self_wake() {
    struct SelfWakeProbe {
        port: Option<EdgePort<Ledger>>,
        poller: PipePoller,
        waker: Arc<PipeWaker>,
        trigger: Arc<AtomicBool>,
        checked: Arc<AtomicBool>,
        self_woke: Arc<AtomicBool>,
        answers: Arc<Mutex<Vec<Outcome<Ledger>>>>,
        returned: Arc<Mutex<Option<EdgePort<Ledger>>>>,
        done: bool,
    }

    impl Resident for SelfWakeProbe {
        fn take_in(&mut self, mode: PollMode) -> bool {
            if mode == PollMode::Poll {
                let _ = self.poller.poll_nonblocking();
            }
            false
        }
        fn hand_out(&mut self) -> bool {
            let mut worked = false;
            if let Some(port) = self.port.as_mut() {
                while let Some(ev) = port.poll() {
                    if let EdgeEvent::Outcome { outcome, .. } = ev {
                        self.answers.lock().unwrap().push(outcome);
                        worked = true;
                    }
                }
            }
            worked
        }
        fn has_pending_work(&self) -> bool {
            false
        }
        fn sleep(&mut self) -> bool {
            let Some(port) = self.port.as_mut() else {
                return true;
            };
            if self.trigger.swap(false, Ordering::SeqCst) {
                // Queue a same-partition command WITHOUT flushing first, then
                // call `port.sleep()` (which calls `port.flush()` while this
                // partition has already published `IN_POLL`).
                port.command(1, 55, Origin::key("a"), None, Command::Deposit(7))
                    .unwrap();
                let before = self.waker.wakes.load(Ordering::SeqCst);
                let _ = port.sleep();
                let after = self.waker.wakes.load(Ordering::SeqCst);
                self.self_woke.store(after != before, Ordering::SeqCst);
                self.checked.store(true, Ordering::SeqCst);
                return true;
            }
            port.sleep()
        }
        fn wait(&mut self, timeout: Duration) {
            let _ = self.poller.wait(timeout);
        }
        fn awake(&mut self) {
            if let Some(port) = self.port.as_ref() {
                port.awake();
            }
        }
        fn poll_fd(&self) -> Option<RawFd> {
            Some(self.poller.fd())
        }
        fn waker(&self) -> Arc<dyn ResidentWaker> {
            self.waker.clone()
        }
        fn close(&mut self, _how: ResidentClose) {
            *self.returned.lock().unwrap() = self.port.take();
            self.done = true;
        }
        fn is_done(&self) -> bool {
            self.done
        }
    }

    let disk = fast_disk();
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.spin = 0;
            c.max_sleep = LONG_SLEEP;
        })
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap();

    let port = runtime.lend_resident_port(0).unwrap();
    let (poller, waker) = PipePoller::new();
    let trigger = Arc::new(AtomicBool::new(false));
    let checked = Arc::new(AtomicBool::new(false));
    let self_woke = Arc::new(AtomicBool::new(false));
    let answers = Arc::new(Mutex::new(Vec::new()));
    let returned = Arc::new(Mutex::new(None));
    let probe = SelfWakeProbe {
        port: Some(port),
        poller,
        waker,
        trigger: trigger.clone(),
        checked: checked.clone(),
        self_woke: self_woke.clone(),
        answers: answers.clone(),
        returned: returned.clone(),
        done: false,
    };
    let rhandle = runtime.attach_resident(0, Box::new(probe)).unwrap();
    wait_for("probe entered initial IN_POLL", || {
        runtime.handle().sleeps(0).in_poll >= 1
    });

    trigger.store(true, Ordering::SeqCst);
    rhandle.wake();
    wait_for("probe checked sleep() and command committed", || {
        checked.load(Ordering::SeqCst) && answers.lock().unwrap().len() == 1
    });
    assert!(
        !self_woke.load(Ordering::SeqCst),
        "EdgePort::flush inside sleep() must not self-wake resident partition"
    );
    assert!(matches!(
        answers.lock().unwrap()[0],
        Outcome::Accepted {
            reply: Balance(7),
            ..
        }
    ));

    rhandle.close(ResidentClose::Drain);
    assert_eq!(rhandle.wait(PATIENCE), Some(ResidentExit::Closed));
    let port = returned.lock().unwrap().take().unwrap();
    let counts = port.path_counts();
    assert_eq!(counts.partition_wakeups, 0, "{counts:?}");
    assert_eq!(counts.request_handoffs, 0, "{counts:?}");
    assert_eq!(counts.answer_handoffs, 0, "{counts:?}");
    assert_eq!(counts.edge_wakeups, 0, "{counts:?}");
    runtime.return_resident_port(port).unwrap();
    runtime.shutdown();
}
