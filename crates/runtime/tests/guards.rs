//! What a panic away from the partition threads does to a runtime: on a
//! follower thread, in a projection, a sink, a subscription catching up or
//! the copy that snapshots are taken from, and on a blob worker.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    DirStorage, EdgeEvent, EdgePort, GroupConfig, Handle, Inbound, Origin, Outcome, PeerLinks,
    ReplicaConfig, Runtime, RuntimeError, Storage,
};
use zr_core::{
    App, ApplyCtx, BlobRef, BlobStore, BlobWriteId, CodecCtx, CodecError, Committed, DecideCtx,
    DecodeOutcome, Log, Lsn, PartitionId, Position, Projection, QueryCtx, RefusalCode, Sink,
    SinkError, SnapshotCtx, SnapshotStore, StoreError, Timestamp, ViewBatch,
};
use zr_io::{Faults, SimClock, SimDisk};
use zr_store::{MemSnapshotStore, MemViewStore};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Balance, Command, Fact, Ledger};

/// The routing seed of the groups these tests start.
const GROUP_SEED: zr_core::RoutingSeed = zr_core::RoutingSeed::from_bytes([7; 16]);

/// Far longer than anything here takes when it works.
const LONG: Duration = Duration::from_secs(20);
/// Long enough for a follower or a worker to do what it is waited for, and
/// short enough to wait out when it never does.
const SOON: Duration = Duration::from_secs(5);

fn wait_for(what: &str, within: Duration, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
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

/// A key that the runtime routes to `partition`.
fn key_for<A: App>(handle: &Handle<A>, partition: PartitionId) -> String {
    (0..)
        .map(|i| format!("k{i}"))
        .find(|k| handle.partition_of(k.as_bytes()) == partition)
        .unwrap()
}

/// Whether health lists the follower `name` of `partition` as failing with
/// an error that holds `text`.
fn failing<A: App>(runtime: &Runtime<A>, partition: PartitionId, name: &str, text: &str) -> bool {
    runtime
        .health()
        .followers
        .iter()
        .any(|(p, follower, error)| *p == partition && follower == name && error.contains(text))
}

// ---- views and sinks

fn deposited(outcome: Outcome<Ledger>) -> Position {
    match outcome {
        Outcome::Accepted {
            position,
            reply: Balance(_),
            ..
        } => position,
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    }
}

/// The key and the position of every fact a projection was given, in order.
type Given = Arc<Mutex<Vec<(Vec<u8>, Lsn)>>>;

/// The last deposit of every account. It panics while it is shaken, if it is
/// the one that can be.
struct Shaky {
    shaken: Option<Arc<AtomicBool>>,
    given: Given,
}

impl Projection<Ledger> for Shaky {
    fn name(&self) -> &str {
        "shaky"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        self.given.lock().unwrap().push((key.to_vec(), lsn));
        let shaken = self
            .shaken
            .as_ref()
            .is_some_and(|shaken| shaken.load(Ordering::SeqCst));
        assert!(!shaken, "the projection is shaken");
        if let Fact::Deposited(amount) = fact {
            out.puts.push((key.to_vec(), amount.to_le_bytes().to_vec()));
        }
    }
}

#[test]
fn a_projection_that_panics_shows_in_health_and_holds_up_no_other_partition() {
    let shaken = Arc::new(AtomicBool::new(false));
    let given = Arc::new(Mutex::new(Vec::new()));
    let runtime = {
        let (shaken, given) = (shaken.clone(), given.clone());
        Runtime::builder(Ledger)
            .partitions(2)
            .memory()
            // One thread follows both partitions.
            .configure(|cfg| cfg.follower_threads = 1)
            .view(move |partition| {
                let projection = Shaky {
                    shaken: (partition == 0).then(|| shaken.clone()),
                    given: given.clone(),
                };
                Ok((
                    Box::new(projection) as Box<dyn Projection<Ledger>>,
                    Box::new(MemViewStore::new()) as _,
                ))
            })
            .start()
            .unwrap()
    };
    let handle = runtime.handle();
    let view = handle.view("shaky").expect("the view is there");
    let (first, second) = (key_for(&handle, 0), key_for(&handle, 1));
    let reached = |at: Position| view.checkpoint(at.partition).unwrap() >= at.lsn;

    let at = deposited(handle.command(first.clone(), Command::Deposit(1)).wait());
    wait_for("the view to take the first deposit", LONG, || reached(at));

    shaken.store(true, Ordering::SeqCst);
    let lost = deposited(handle.command(first.clone(), Command::Deposit(2)).wait());
    wait_for("health to show the projection that panicked", SOON, || {
        failing(&runtime, 0, "shaky", "the projection is shaken")
    });
    assert!(!runtime.health().is_ok());
    // The view of the other partition is fed by the same thread, and goes
    // on.
    let other = deposited(handle.command(second.clone(), Command::Deposit(5)).wait());
    wait_for("the other partition's view to go on", SOON, || {
        reached(other)
    });
    assert!(
        !reached(lost),
        "the view holds nothing of a fact its projection could not take"
    );
    assert!(failing(&runtime, 0, "shaky", "the projection is shaken"));

    shaken.store(false, Ordering::SeqCst);
    wait_for("the view to take the deposit it could not", LONG, || {
        reached(lost)
    });
    wait_for("health to recover", LONG, || runtime.health().is_ok());
    assert_eq!(
        view.get(0, first.as_bytes()).unwrap(),
        Some(2u64.to_le_bytes().to_vec())
    );
    // What the projection could not take the first time it was given again.
    let times = given
        .lock()
        .unwrap()
        .iter()
        .filter(|(key, lsn)| key == first.as_bytes() && *lsn == lost.lsn)
        .count();
    assert!(times >= 2, "given {times} times");
    runtime.shutdown();
}

/// A sink that panics while it is told to.
#[derive(Clone, Default)]
struct Jumpy {
    given: Arc<Mutex<Vec<Lsn>>>,
    jumps: Arc<AtomicBool>,
}

impl Sink for Jumpy {
    fn name(&self) -> &str {
        "jumpy"
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        let given = self.given.lock().unwrap();
        Ok(given.last().copied().unwrap_or(Lsn::ZERO))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        assert!(!self.jumps.load(Ordering::SeqCst), "the sink jumped");
        let mut given = self.given.lock().unwrap();
        given.extend(batch.iter().map(|record| record.lsn));
        Ok(())
    }
}

#[test]
fn a_sink_that_panics_shows_in_health_and_is_given_its_records_again() {
    let sink = Jumpy::default();
    let runtime = {
        let sink = sink.clone();
        Runtime::builder(Ledger)
            .memory()
            .sink(move |_| Box::new(sink.clone()))
            .start()
            .unwrap()
    };
    let handle = runtime.handle();
    let given = |sink: &Jumpy| sink.given.lock().unwrap().clone();
    deposited(handle.command("alice", Command::Deposit(1)).wait());
    wait_for("the sink to be given the first record", LONG, || {
        given(&sink) == [Lsn(1)]
    });

    sink.jumps.store(true, Ordering::SeqCst);
    deposited(handle.command("alice", Command::Deposit(2)).wait());
    deposited(handle.command("alice", Command::Deposit(3)).wait());
    wait_for("health to show the sink that panicked", SOON, || {
        failing(&runtime, 0, "jumpy", "the sink jumped")
    });
    assert_eq!(given(&sink), [Lsn(1)]);

    sink.jumps.store(false, Ordering::SeqCst);
    wait_for("the sink to be given the rest", LONG, || {
        given(&sink).len() >= 3
    });
    wait_for("health to recover", LONG, || runtime.health().is_ok());
    // Every record once, in order.
    assert_eq!(given(&sink), [Lsn(1), Lsn(2), Lsn(3)]);
    runtime.shutdown();
}

// ---- blob workers

/// What a blob starts with that [`Cracked`] cannot store.
const CRACK: &[u8] = b"crack";

/// A blob store that panics when it is given a blob that starts with
/// [`CRACK`].
struct Cracked {
    inner: Box<dyn BlobStore>,
}

impl Cracked {
    fn new() -> Cracked {
        Cracked {
            inner: Box::new(zr_blob::MemBlobStore::new()),
        }
    }
}

impl BlobStore for Cracked {
    fn begin(&mut self) -> Result<BlobWriteId, StoreError> {
        self.inner.begin()
    }

    fn write(&mut self, id: BlobWriteId, data: &[u8]) -> Result<(), StoreError> {
        assert!(!data.starts_with(CRACK), "the blob store cracked");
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

    fn share(&self) -> Option<Box<dyn BlobStore>> {
        Some(Box::new(Cracked {
            inner: self.inner.share()?,
        }))
    }
}

/// The next thing that comes out of `port`.
fn next_event<A: App>(port: &mut EdgePort<A>, within: Duration, what: &str) -> EdgeEvent<A> {
    let deadline = Instant::now() + within;
    loop {
        if let Some(event) = port.poll() {
            return event;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_micros(200));
    }
}

/// Sends a blob the store cannot take through `port`, and checks that its
/// caller is told so.
fn store_what_cracks(port: &mut EdgePort<Ledger>, request: u64) {
    port.store_blob(1, request, Bytes::from_static(b"crack it"))
        .unwrap();
    let event = next_event(port, SOON, "the answer for the blob that cracked the store");
    let EdgeEvent::BlobStored {
        conn: 1,
        request: answered,
        result,
    } = event
    else {
        panic!("expected the answer to the store");
    };
    assert_eq!(answered, request);
    let refusal = result.expect_err("the store panicked");
    assert_eq!(refusal.code, RefusalCode::Internal, "{refusal:?}");
    assert!(
        refusal.detail.contains("the blob store cracked"),
        "{}",
        refusal.detail
    );
    assert_eq!(port.outstanding(), 0);
}

#[test]
fn a_blob_store_that_panics_answers_its_caller_and_shows_in_health() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(Cracked::new())
        .configure(|cfg| cfg.blob_workers = 1)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let kept = handle
        .store_blob(Bytes::from_static(b"kept"))
        .wait()
        .unwrap();
    assert!(runtime.health().is_ok());

    let mut port = runtime.edge(|| {}).unwrap();
    store_what_cracks(&mut port, 1);
    let health = runtime.health();
    assert!(!health.is_ok(), "{health:?}");
    assert_eq!(health.blob_workers.len(), 1, "{health:?}");
    let (worker, said) = &health.blob_workers[0];
    assert_eq!(*worker, 0);
    assert!(said.contains("the blob store cracked"), "{health:?}");

    // The only worker's handle onto the store cannot be trusted any more.
    // Whoever comes now is told so, and does not wait.
    let Ok(loaded) = handle.load_blob(kept).wait_timeout(SOON) else {
        panic!("a load after the store panicked was left waiting");
    };
    assert_eq!(loaded.unwrap_err().code, RefusalCode::Internal);
    port.store_blob(1, 2, Bytes::from_static(b"fine")).unwrap();
    match next_event(&mut port, SOON, "the answer to a store after the panic") {
        EdgeEvent::BlobStored {
            request: 2, result, ..
        } => assert_eq!(result.unwrap_err().code, RefusalCode::Internal),
        _ => panic!("expected the answer to the store"),
    }
    assert_eq!(port.outstanding(), 0);
    runtime.shutdown();
    assert_eq!(
        handle.load_blob(kept).wait().unwrap_err().code,
        RefusalCode::ShuttingDown
    );
}

#[test]
fn a_blob_worker_whose_store_panics_leaves_the_others_to_serve() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(Cracked::new())
        .configure(|cfg| cfg.blob_workers = 2)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut port = runtime.edge(|| {}).unwrap();
    store_what_cracks(&mut port, 1);
    let health = runtime.health();
    assert!(!health.is_ok(), "{health:?}");
    assert_eq!(health.blob_workers.len(), 1, "{health:?}");

    // The worker that is left has a handle of its own, and stores and loads
    // for everyone.
    for i in 0..16u8 {
        let data = vec![i; 100];
        let Ok(stored) = handle.store_blob(data.clone()).wait_timeout(SOON) else {
            panic!("a store was left waiting");
        };
        let blob = stored.unwrap();
        let Ok(loaded) = handle.load_blob(blob).wait_timeout(SOON) else {
            panic!("a load was left waiting");
        };
        assert_eq!(&loaded.unwrap()[..], &data[..]);
    }

    // The second worker's handle goes the same way, and then everyone is
    // refused.
    store_what_cracks(&mut port, 2);
    let Ok(stored) = handle.store_blob(vec![1u8; 10]).wait_timeout(SOON) else {
        panic!("a store after the last worker's store panicked was left waiting");
    };
    assert_eq!(stored.unwrap_err().code, RefusalCode::Internal);
    let health = runtime.health();
    let mut workers: Vec<usize> = health.blob_workers.iter().map(|(w, _)| *w).collect();
    workers.sort_unstable();
    assert_eq!(workers, [0, 1], "{health:?}");
    runtime.shutdown();
}

// ---- an application that fails away from its partition's thread

/// The command whose fact [`Moody`] cannot publish.
const UNPUBLISHED: u64 = 19;
/// The command whose fact [`Moody`] waits at its gate with before it fails
/// to publish it.
const HELD: u64 = 23;
/// The command whose fact [`Moody`] cannot apply from the log while it is
/// told so.
const UNREPLAYED: u64 = 29;

/// Holds up whoever waits at it until it is opened.
#[derive(Default)]
struct Gate {
    open: Mutex<bool>,
    opened: Condvar,
}

impl Gate {
    fn wait(&self) {
        let deadline = Instant::now() + LONG;
        let mut open = self.open.lock().unwrap();
        while !*open && Instant::now() < deadline {
            open = self.opened.wait_timeout(open, LONG).unwrap().0;
        }
    }

    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }
}

/// What the test tells [`Moody`], and what it hears back.
#[derive(Default)]
struct Mood {
    gate: Gate,
    /// How many times a fact has come to the gate to be published.
    held: AtomicUsize,
    /// While set, [`UNREPLAYED`] cannot be applied from the log.
    replay_fails: AtomicBool,
}

/// An application that adds up what it is sent, takes snapshots, and fails
/// where its commands and its mood tell it to.
struct Moody {
    mood: Arc<Mood>,
}

impl App for Moody {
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
        facts.push(*command);
        Ok(state + command)
    }

    fn apply(&self, state: &mut u64, fact: &u64, ctx: &mut ApplyCtx<'_>) {
        // The state is changed before the panic, as by an application that
        // fails half way through a fact.
        *state += fact;
        let fails =
            ctx.replay && *fact == UNREPLAYED && self.mood.replay_fails.load(Ordering::SeqCst);
        assert!(!fails, "twenty-nine cannot be replayed");
    }

    fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
    }

    fn publish(&self, key: &[u8], fact: &u64, out: &mut zr_core::Publish<'_>) {
        assert!(*fact != UNPUBLISHED, "nineteen cannot be published");
        if *fact == HELD {
            self.mood.held.fetch_add(1, Ordering::SeqCst);
            self.mood.gate.wait();
            panic!("twenty-three cannot be published");
        }
        out.push(key, &fact.to_le_bytes());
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
            .map_err(|_| CodecError::new("not eight bytes"))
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

    fn snapshot(&self, state: &u64, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(&state.to_le_bytes());
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<u64, CodecError> {
        bytes
            .try_into()
            .map(u64::from_le_bytes)
            .map_err(|_| CodecError::new("not eight bytes"))
    }
}

fn accepted(outcome: Outcome<Moody>) -> Position {
    match outcome {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected the command to be accepted, got {other:?}"),
    }
}

fn total(handle: &Handle<Moody>, key: &str) -> u64 {
    match handle.query(key, ()).wait() {
        Outcome::Answer { answer, .. } => answer,
        other => panic!("expected an answer, got {other:?}"),
    }
}

/// What came out of a port, in order: connection, request, outcome.
type Seen = Vec<(u64, u64, Outcome<Moody>)>;

/// Polls `port` until something comes out that `wanted` says yes to, and
/// adds everything that came out to `seen`.
fn until(
    port: &mut EdgePort<Moody>,
    seen: &mut Seen,
    within: Duration,
    what: &str,
    wanted: impl Fn(u64, u64, &Outcome<Moody>) -> bool,
) {
    let deadline = Instant::now() + within;
    loop {
        match port.poll() {
            Some(EdgeEvent::Outcome {
                conn,
                request,
                outcome,
            }) => {
                let done = wanted(conn, request, &outcome);
                seen.push((conn, request, outcome));
                if done {
                    return;
                }
            }
            Some(_) => panic!("no blob was asked for"),
            None => {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for {what}; so far {seen:?}"
                );
                std::thread::sleep(Duration::from_micros(200));
            }
        }
    }
}

/// Everything `seen` holds for `request` of connection 1.
fn all_for(seen: &Seen, request: u64) -> Vec<&Outcome<Moody>> {
    seen.iter()
        .filter(|(c, r, _)| (*c, *r) == (1, request))
        .map(|(_, _, outcome)| outcome)
        .collect()
}

/// One partition on a disk in memory.
fn one_partition(mood: &Arc<Mood>) -> Runtime<Moody> {
    Runtime::builder(Moody { mood: mood.clone() })
        .partitions(1)
        .storage(DirStorage::new(disk().dir("data")))
        .start()
        .unwrap()
}

// ---- subscriptions that catch up

#[test]
fn a_panic_while_a_subscription_catches_up_shows_in_health_and_ends_it_as_lagged() {
    let mood = Arc::new(Mood::default());
    let runtime = one_partition(&mood);
    let handle = runtime.handle();
    // The history of two keys, decided while nobody listens: nothing is
    // published for it on the partition's thread.
    accepted(handle.command("doomed", UNPUBLISHED).wait());
    accepted(handle.command("fine", 5).wait());

    let mut port = runtime.edge(|| {}).unwrap();
    let mut seen = Seen::new();
    port.subscribe_after(1, 1, "doomed", zr_core::Position::default())
        .unwrap();
    until(
        &mut port,
        &mut seen,
        SOON,
        "the subscriber to be told that it lagged",
        |c, r, outcome| (c, r) == (1, 1) && matches!(outcome, Outcome::Lagged { .. }),
    );
    assert!(
        matches!(
            all_for(&seen, 1)[..],
            [Outcome::Subscribed { .. }, Outcome::Lagged { .. }]
        ),
        "{seen:?}"
    );
    wait_for("health to show the catch-up that panicked", SOON, || {
        failing(&runtime, 0, "catch-up", "nineteen cannot be published")
    });

    // The thread that catches subscriptions up is there for the next one.
    port.subscribe_after(1, 2, "fine", zr_core::Position::default())
        .unwrap();
    until(
        &mut port,
        &mut seen,
        SOON,
        "the history of the other key",
        |c, r, outcome| (c, r) == (1, 2) && matches!(outcome, Outcome::Push { .. }),
    );
    let Some(Outcome::Push { body, .. }) = all_for(&seen, 2).last().copied() else {
        panic!("expected the item: {seen:?}");
    };
    assert_eq!(&body[..], &5u64.to_le_bytes()[..]);
    assert!(
        matches!(
            all_for(&seen, 1)[..],
            [Outcome::Subscribed { .. }, Outcome::Lagged { .. }]
        ),
        "nothing follows the notice: {seen:?}"
    );
    runtime.shutdown();
}

#[test]
fn an_unsubscribe_that_waits_on_a_follower_is_answered_when_the_follower_panics() {
    let mood = Arc::new(Mood::default());
    let runtime = one_partition(&mood);
    let handle = runtime.handle();
    accepted(handle.command("held", HELD).wait());

    let mut port = runtime.edge(|| {}).unwrap();
    let mut seen = Seen::new();
    port.subscribe_after(1, 1, "held", zr_core::Position::default())
        .unwrap();
    wait_for("the follower to start on the history", LONG, || {
        mood.held.load(Ordering::SeqCst) == 1
    });
    // The follower has a part of the catch-up, so the unsubscribe waits
    // until it has reported.
    port.unsubscribe(1, 1, "held").unwrap();
    // A command behind the unsubscribe. Once it is answered, the partition
    // has taken the unsubscribe.
    port.command(1, 2, Origin::key("other"), None, 1).unwrap();
    until(
        &mut port,
        &mut seen,
        LONG,
        "the command behind the unsubscribe",
        |c, r, outcome| (c, r) == (1, 2) && outcome.is_answer(),
    );
    assert!(
        matches!(all_for(&seen, 1)[..], [Outcome::Subscribed { .. }]),
        "the unsubscribe waits for the follower: {seen:?}"
    );

    mood.gate.open();
    until(
        &mut port,
        &mut seen,
        SOON,
        "the unsubscribe to be answered",
        |c, r, outcome| (c, r) == (1, 1) && matches!(outcome, Outcome::Unsubscribed),
    );
    // Nothing follows it.
    port.command(1, 3, Origin::key("other"), None, 1).unwrap();
    until(
        &mut port,
        &mut seen,
        LONG,
        "a command after the unsubscribe",
        |c, r, outcome| (c, r) == (1, 3) && outcome.is_answer(),
    );
    assert!(
        matches!(
            all_for(&seen, 1)[..],
            [Outcome::Subscribed { .. }, Outcome::Unsubscribed]
        ),
        "{seen:?}"
    );
    assert_eq!(port.outstanding(), 0);
    assert!(port.poll().is_none());
    wait_for("health to show the catch-up that panicked", SOON, || {
        failing(&runtime, 0, "catch-up", "twenty-three cannot be published")
    });
    runtime.shutdown();
}

// ---- the copy that snapshots are taken from

/// Storage in memory whose snapshots the test can look at, and that
/// outlives the runtimes opened on it.
#[derive(Clone)]
struct MemStorage {
    log: MemLog,
    snaps: MemSnapshotStore,
}

impl MemStorage {
    fn new() -> MemStorage {
        MemStorage {
            log: MemLog::new(),
            snaps: MemSnapshotStore::new(),
        }
    }

    /// The position of the newest snapshot.
    fn newest(&self) -> Option<Lsn> {
        let mut snaps = self.snaps.clone();
        snaps.latest().unwrap().map(|(lsn, _)| lsn)
    }
}

impl Storage for MemStorage {
    fn check_partitions(&mut self, _partitions: u32) -> Result<(), StoreError> {
        Ok(())
    }

    fn log(&mut self, _partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        Ok(Box::new(self.log.reopen()))
    }

    fn snapshots(
        &mut self,
        _partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        Ok(Some(Box::new(self.snaps.clone())))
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
fn a_snapshot_copy_whose_apply_panics_shows_in_health_and_saves_nothing_half_applied() {
    let mood = Arc::new(Mood::default());
    mood.replay_fails.store(true, Ordering::SeqCst);
    let storage = MemStorage::new();
    let start = || {
        Runtime::builder(Moody { mood: mood.clone() })
            .partitions(1)
            .storage(storage.clone())
            .configure(|cfg| cfg.snapshot_every = 2)
            .start()
            .unwrap()
    };
    let runtime = start();
    let handle = runtime.handle();
    // The partition applies what it decides; the copy applies it again from
    // the log, and fails at the third record.
    let commands = [1, 2, UNREPLAYED, 3, 4];
    for command in commands {
        accepted(handle.command("k", command).wait());
    }
    let sum: u64 = commands.iter().sum();
    wait_for("health to show the copy that panicked", SOON, || {
        failing(&runtime, 0, "snapshots", "twenty-nine cannot be replayed")
    });
    // Nothing is saved of a copy that holds half a record.
    assert!(storage.newest() <= Some(Lsn(2)), "{:?}", storage.newest());

    mood.replay_fails.store(false, Ordering::SeqCst);
    wait_for("health to recover", LONG, || runtime.health().is_ok());
    wait_for("a snapshot past the record", LONG, || {
        storage.newest() >= Some(Lsn(4))
    });
    assert_eq!(total(&handle, "k"), sum);
    runtime.shutdown();

    // The partition starts from what the copy saved, and that holds every
    // record once.
    assert_eq!(storage.newest(), Some(Lsn(5)));
    let runtime = start();
    assert_eq!(total(&runtime.handle(), "k"), sum);
    runtime.shutdown();
}

/// The links of a group of one: there is no one to send to.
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

/// Timers for a group that forms quickly.
fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20_000_000;
    c.election_timeout = 300_000_000;
    c.request_timeout = 50_000_000;
}

#[test]
fn a_standby_whose_apply_panics_takes_its_replica_out_of_the_group() {
    let mood = Arc::new(Mood::default());
    let mut cfg = GroupConfig::new(7, 0, 1, GROUP_SEED);
    cfg.new_group = true;
    cfg.tune = quick;
    let runtime = Runtime::builder(Moody { mood: mood.clone() })
        .partitions(1)
        .storage(DirStorage::new(disk().dir("node")))
        .group(cfg, Arc::new(NoPeers))
        .start()
        .unwrap();
    let handle = runtime.handle();
    let deadline = Instant::now() + LONG;
    while !matches!(handle.command("k", 1).wait(), Outcome::Accepted { .. }) {
        assert!(Instant::now() < deadline, "the group never took a command");
        std::thread::sleep(Duration::from_millis(2));
    }

    // The primary's engine applies what it decides. The standby applies it
    // again once it is committed, from the log, and fails.
    mood.replay_fails.store(true, Ordering::SeqCst);
    accepted(handle.command("k", UNREPLAYED).wait());
    wait_for("health to show the replica that left", SOON, || {
        runtime.health().stopped.iter().any(|(partition, reason)| {
            *partition == 0 && reason.contains("twenty-nine cannot be replayed")
        })
    });
    // The standby is what the next engine would be copied from, so the
    // replica serves nothing more.
    let Outcome::Refused(refusal) = handle.command("k", 1).wait() else {
        panic!("a replica that left its group accepted a command");
    };
    assert_eq!(refusal.code, RefusalCode::Stopped, "{refusal:?}");
    assert!(
        refusal.detail.contains("twenty-nine cannot be replayed"),
        "{}",
        refusal.detail
    );
    runtime.shutdown();
}
