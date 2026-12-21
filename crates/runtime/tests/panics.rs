//! What a panic of the application does to a runtime: who gets an answer,
//! and how many.

use std::io;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    DirStorage, EdgeEvent, EdgePort, GroupConfig, Handle, Inbound, Origin, Outcome, PeerLinks,
    ReplicaConfig, Runtime,
};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
    RefusalCode,
};
use zr_io::{Faults, SimClock, SimDisk};

/// The routing seed of the groups these tests start.
const GROUP_SEED: zr_core::RoutingSeed = zr_core::RoutingSeed::from_bytes([7; 16]);

/// Far longer than anything here takes when it works.
const LONG: Duration = Duration::from_secs(20);

/// The command [`Brittle`] waits with until its gate is opened.
const WAIT: u64 = 99;
/// The command whose fact [`Brittle`] cannot publish.
const UNPUBLISHED: u64 = 19;
/// The query [`Brittle`] cannot answer.
const UNANSWERED: u64 = 17;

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

/// An application that adds up what it is sent, and fails where its
/// commands and queries tell it to.
struct Brittle {
    gate: Arc<Gate>,
}

impl App for Brittle {
    type Command = u64;
    type Query = u64;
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
        if *command == WAIT {
            self.gate.wait();
        }
        facts.push(*command);
        Ok(state + command)
    }

    fn apply(&self, state: &mut u64, fact: &u64, _ctx: &mut ApplyCtx<'_>) {
        *state += fact;
    }

    fn query(&self, state: &u64, query: &u64, _ctx: &QueryCtx<'_>) -> u64 {
        assert!(*query != UNANSWERED, "seventeen cannot be answered");
        state + query
    }

    fn publish(&self, key: &[u8], fact: &u64, out: &mut zr_core::Publish<'_>) {
        assert!(*fact != UNPUBLISHED, "nineteen cannot be published");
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
fn key_for(handle: &Handle<Brittle>, partition: PartitionId) -> String {
    (0..)
        .map(|i| format!("k{i}"))
        .find(|k| handle.partition_of(k.as_bytes()) == partition)
        .unwrap()
}

/// What came out of a port, in order: connection, request, outcome.
type Seen = Vec<(u64, u64, Outcome<Brittle>)>;

/// Polls `port` until the answer to `request` of `conn` has come, and adds
/// everything that came out to `seen`.
fn until_answered(port: &mut EdgePort<Brittle>, seen: &mut Seen, conn: u64, request: u64) {
    let deadline = Instant::now() + LONG;
    loop {
        match port.poll() {
            Some(EdgeEvent::Outcome {
                conn: c,
                request: r,
                outcome,
            }) => {
                let done = (c, r) == (conn, request) && outcome.is_answer();
                seen.push((c, r, outcome));
                if done {
                    return;
                }
            }
            Some(_) => panic!("no blob was asked for"),
            None => {
                assert!(
                    Instant::now() < deadline,
                    "no answer to request {request} of connection {conn}; so far {seen:?}"
                );
                std::thread::sleep(Duration::from_micros(200));
            }
        }
    }
}

/// The answers `seen` holds for `request` of `conn`.
fn answers(seen: &Seen, conn: u64, request: u64) -> Vec<&Outcome<Brittle>> {
    seen.iter()
        .filter(|(c, r, outcome)| (*c, *r) == (conn, request) && outcome.is_answer())
        .map(|(_, _, outcome)| outcome)
        .collect()
}

/// Sends a command whose fact cannot be published to a key that has a
/// subscriber, while a request to another partition stays unanswered, and
/// checks that the command got one answer and took one place off the count
/// of what the port waits for.
///
/// `doomed` and `fine` are keys of two partitions. The partition of `fine`
/// is held up in the application until the gate opens.
fn one_answer_after_a_panic_while_publishing(
    runtime: &Runtime<Brittle>,
    gate: &Gate,
    doomed: &str,
    fine: &str,
) {
    let mut port = runtime.edge(|| {}).unwrap();
    let mut seen = Seen::new();
    // A subscriber, so that what is decided for the key is published.
    port.subscribe(1, 1, doomed).unwrap();
    until_answered(&mut port, &mut seen, 1, 1);
    assert!(matches!(seen[0].2, Outcome::Subscribed { .. }), "{seen:?}");
    // A request that stays unanswered throughout.
    port.command(2, 1, Origin::key(fine), None, WAIT).unwrap();
    assert_eq!(port.outstanding(), 1);

    port.command(1, 2, Origin::key(doomed), None, UNPUBLISHED)
        .unwrap();
    until_answered(&mut port, &mut seen, 1, 2);
    // Two more requests, one after the other. The partition hands out
    // everything it holds in the turn it takes the first in, so whatever it
    // had for the command has come out before the answer to the second.
    for request in [3, 4] {
        port.command(1, request, Origin::key(doomed), None, 1)
            .unwrap();
        until_answered(&mut port, &mut seen, 1, request);
    }

    let given = answers(&seen, 1, 2);
    assert_eq!(given.len(), 1, "one request, one answer: {seen:?}");
    let Outcome::Refused(refusal) = given[0] else {
        panic!("nothing was published, so nothing was accepted: {seen:?}");
    };
    // The record was written to no log, and the caller is told what every
    // caller of a partition that stops is told: the outcome is unknown.
    assert_eq!(refusal.code, RefusalCode::Stopped, "{refusal:?}");
    assert!(
        refusal.detail.contains("nineteen cannot be published"),
        "{}",
        refusal.detail
    );
    for request in [3, 4] {
        let later = answers(&seen, 1, request);
        assert_eq!(later.len(), 1, "{seen:?}");
        assert!(
            later[0]
                .refusal()
                .is_some_and(|r| r.code == RefusalCode::Stopped),
            "{seen:?}"
        );
    }
    // The subscriber is told once that its subscription is over.
    let ended = seen
        .iter()
        .filter(|(c, r, o)| (*c, *r) == (1, 1) && matches!(o, Outcome::Ended { .. }))
        .count();
    assert_eq!(ended, 1, "{seen:?}");
    assert_eq!(
        port.outstanding(),
        1,
        "the port waits for the request that is held up, and for nothing else"
    );
    assert_eq!(runtime.health().stopped.len(), 1);

    gate.open();
    until_answered(&mut port, &mut seen, 2, 1);
    assert!(
        matches!(answers(&seen, 2, 1)[..], [Outcome::Accepted { .. }]),
        "{seen:?}"
    );
    assert_eq!(port.outstanding(), 0);
    assert!(port.poll().is_none());
}

#[test]
fn a_panic_while_publishing_gives_the_request_one_answer() {
    let gate = Arc::new(Gate::default());
    let runtime = Runtime::builder(Brittle { gate: gate.clone() })
        .partitions(2)
        .storage(DirStorage::new(disk().dir("data")))
        .start()
        .unwrap();
    let handle = runtime.handle();
    let (doomed, fine) = (key_for(&handle, 0), key_for(&handle, 1));
    one_answer_after_a_panic_while_publishing(&runtime, &gate, &doomed, &fine);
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

/// A group of one replica that is the primary of both its partitions, each
/// with its engine up.
fn group_of_one(gate: &Arc<Gate>) -> Runtime<Brittle> {
    let mut cfg = GroupConfig::new(7, 0, 1, GROUP_SEED);
    cfg.new_group = true;
    cfg.tune = quick;
    let runtime = Runtime::builder(Brittle { gate: gate.clone() })
        .partitions(2)
        .storage(DirStorage::new(disk().dir("node")))
        .group(cfg, Arc::new(NoPeers))
        .start()
        .unwrap();
    let handle = runtime.handle();
    for partition in 0..2 {
        let key = key_for(&handle, partition);
        let deadline = Instant::now() + LONG;
        while !matches!(
            handle.command(key.clone(), 1).wait(),
            Outcome::Accepted { .. }
        ) {
            assert!(
                Instant::now() < deadline,
                "partition {partition} never took a command"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    runtime
}

#[test]
fn a_panic_while_publishing_gives_the_request_one_answer_in_a_group() {
    let gate = Arc::new(Gate::default());
    let runtime = group_of_one(&gate);
    let handle = runtime.handle();
    let (doomed, fine) = (key_for(&handle, 0), key_for(&handle, 1));
    one_answer_after_a_panic_while_publishing(&runtime, &gate, &doomed, &fine);
    runtime.shutdown();
}

/// The network of a group in one process: each message is handed straight
/// to the node it is for, once that node has started.
struct Net {
    nodes: Mutex<Vec<Option<Arc<dyn Inbound>>>>,
}

impl Net {
    fn new(n: usize) -> Arc<Net> {
        Arc::new(Net {
            nodes: Mutex::new((0..n).map(|_| None).collect()),
        })
    }

    fn links(self: &Arc<Net>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(NetLinks {
            me,
            net: self.clone(),
        })
    }
}

struct NetLinks {
    me: u16,
    net: Arc<Net>,
}

impl PeerLinks for NetLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        self.net.nodes.lock().unwrap()[usize::from(self.me)] = Some(inbound);
        Ok(())
    }

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        let inbound = self
            .net
            .nodes
            .lock()
            .unwrap()
            .get(usize::from(to))
            .cloned()
            .flatten();
        match inbound {
            Some(inbound) => {
                inbound.deliver(version, message);
                true
            }
            None => false,
        }
    }

    fn stop(&self) {
        self.net.nodes.lock().unwrap()[usize::from(self.me)] = None;
    }
}

/// A group of three replicas with one partition, and which of them is its
/// primary.
fn group_of_three(gate: &Arc<Gate>) -> (Vec<Runtime<Brittle>>, usize) {
    let net = Net::new(3);
    let nodes: Vec<Runtime<Brittle>> = (0..3)
        .map(|me| {
            let mut cfg = GroupConfig::new(7, me, 3, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = quick;
            Runtime::builder(Brittle { gate: gate.clone() })
                .partitions(1)
                .storage(DirStorage::new(disk().dir("node")))
                .group(cfg, net.links(me))
                .start()
                .unwrap()
        })
        .collect();
    // The primary is the node that takes a command.
    let deadline = Instant::now() + LONG;
    let primary = loop {
        assert!(Instant::now() < deadline, "the group never took a command");
        let took = nodes.iter().position(|node| {
            let call = node.handle().command("k", 1);
            matches!(call.wait_timeout(LONG), Ok(Outcome::Accepted { .. }))
        });
        match took {
            Some(primary) => break primary,
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    };
    (nodes, primary)
}

#[test]
fn a_query_whose_answer_panics_after_it_waited_for_its_group_gets_one_answer() {
    let gate = Arc::new(Gate::default());
    let (nodes, primary) = group_of_three(&gate);

    // The primary of a group of three asks its backups whether it still
    // leads before it answers a query, so the application is asked on a
    // later turn of the partition, when the query is no longer the request
    // in hand.
    let mut port = nodes[primary].edge(|| {}).unwrap();
    let mut seen = Seen::new();
    port.query(1, 1, Origin::key("k"), None, UNANSWERED)
        .unwrap();
    until_answered(&mut port, &mut seen, 1, 1);
    // One more request: whatever else the partition had for the query has
    // come out before its answer.
    port.command(1, 2, Origin::key("k"), None, 1).unwrap();
    until_answered(&mut port, &mut seen, 1, 2);

    let given = answers(&seen, 1, 1);
    assert_eq!(given.len(), 1, "one request, one answer: {seen:?}");
    let Outcome::Refused(refusal) = given[0] else {
        panic!("the application answered nothing: {seen:?}");
    };
    // A query changes nothing, so the query that panicked is refused alone
    // and the partition goes on.
    assert_eq!(refusal.code, RefusalCode::Internal, "{refusal:?}");
    assert!(
        refusal.detail.contains("seventeen cannot be answered"),
        "{}",
        refusal.detail
    );
    let later = answers(&seen, 1, 2);
    assert_eq!(later.len(), 1, "{seen:?}");
    assert!(matches!(later[0], Outcome::Accepted { .. }), "{seen:?}");
    assert_eq!(port.outstanding(), 0);
    assert!(nodes[primary].health().stopped.is_empty());
    for node in nodes {
        node.shutdown();
    }
}

#[test]
fn a_query_that_waits_for_its_group_when_a_command_panics_gets_one_answer() {
    let gate = Arc::new(Gate::default());
    let (nodes, primary) = group_of_three(&gate);

    let mut port = nodes[primary].edge(|| {}).unwrap();
    let mut seen = Seen::new();
    // A subscriber, so that what is decided for the key is published.
    port.subscribe(1, 1, "k").unwrap();
    until_answered(&mut port, &mut seen, 1, 1);
    // A query, which waits for the backups to say that the primary still
    // leads, and right behind it a command whose fact cannot be published.
    port.query(1, 2, Origin::key("k"), None, 1).unwrap();
    port.command(1, 3, Origin::key("k"), None, UNPUBLISHED)
        .unwrap();
    until_answered(&mut port, &mut seen, 1, 3);
    // One more request: whatever the partition had for the two, the
    // answer to the query among it, has come out before its answer.
    port.command(1, 4, Origin::key("k"), None, 1).unwrap();
    until_answered(&mut port, &mut seen, 1, 4);

    let given = answers(&seen, 1, 3);
    assert_eq!(given.len(), 1, "one request, one answer: {seen:?}");
    let refusal = given[0].refusal().expect("nothing was published");
    assert_eq!(refusal.code, RefusalCode::Stopped, "{refusal:?}");
    // The query is answered once: refused with the partition, unless the
    // backups had answered before the command was taken.
    let waited = answers(&seen, 1, 2);
    assert_eq!(waited.len(), 1, "one request, one answer: {seen:?}");
    match waited[0] {
        Outcome::Answer { .. } => {}
        Outcome::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Stopped, "{refusal:?}");
            assert!(
                refusal.detail.contains("nineteen cannot be published"),
                "{}",
                refusal.detail
            );
        }
        other => panic!("not an answer to a query: {other:?}"),
    }
    let later = answers(&seen, 1, 4);
    assert_eq!(later.len(), 1, "{seen:?}");
    assert!(
        later[0]
            .refusal()
            .is_some_and(|r| r.code == RefusalCode::Stopped),
        "{seen:?}"
    );
    assert_eq!(port.outstanding(), 0);
    assert_eq!(nodes[primary].health().stopped.len(), 1);
    for node in nodes {
        node.shutdown();
    }
}

#[test]
fn an_after_commit_panic_during_shutdown_grace_ends_streams_and_answers_edges() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use zr_core::{Hooks, Lsn};
    use zr_io::{Dir, DirLock, File, IoBuf, Pending, Ready};

    const SENTINEL: u64 = 77;

    struct SyncGate {
        armed: AtomicBool,
        hit: AtomicBool,
        open: Mutex<bool>,
        cv: Condvar,
    }

    impl SyncGate {
        fn new() -> Self {
            Self {
                armed: AtomicBool::new(false),
                hit: AtomicBool::new(false),
                open: Mutex::new(true),
                cv: Condvar::new(),
            }
        }

        fn close_and_arm(&self) {
            *self.open.lock().unwrap() = false;
            self.hit.store(false, Ordering::SeqCst);
            self.armed.store(true, Ordering::SeqCst);
        }

        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.cv.notify_all();
        }

        fn is_open_or_mark_hit(&self) -> bool {
            if !self.armed.load(Ordering::SeqCst) {
                return true;
            }
            let open = self.open.lock().unwrap();
            if !*open {
                self.hit.store(true, Ordering::SeqCst);
                self.cv.notify_all();
                return false;
            }
            true
        }

        fn wait_hit(&self) {
            let mut open = self.open.lock().unwrap();
            let deadline = Instant::now() + LONG;
            while !self.hit.load(Ordering::SeqCst) && Instant::now() < deadline {
                open = self
                    .cv
                    .wait_timeout(open, Duration::from_millis(5))
                    .unwrap()
                    .0;
            }
            assert!(
                self.hit.load(Ordering::SeqCst),
                "WAL sync never blocked on gate"
            );
        }
    }

    struct GateFile {
        inner: Box<dyn File>,
        gate: Arc<SyncGate>,
    }

    impl File for GateFile {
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
            self.inner.sync()
        }
        fn set_len(&mut self, len: u64) -> io::Result<()> {
            self.inner.set_len(len)
        }
        fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
            self.inner.begin_write_sync(offset, buf)
        }
        fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
            if !self.gate.is_open_or_mark_hit() {
                return None;
            }
            self.inner.poll_write_sync()
        }
        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }
    }

    struct GateDir {
        inner: Arc<dyn Dir>,
        gate: Arc<SyncGate>,
    }

    impl Dir for GateDir {
        fn list(&self) -> io::Result<Vec<String>> {
            self.inner.list()
        }
        fn exists(&self, name: &str) -> io::Result<bool> {
            self.inner.exists(name)
        }
        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            Ok(Box::new(GateFile {
                inner: self.inner.open(name)?,
                gate: self.gate.clone(),
            }))
        }
        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            Ok(Box::new(GateFile {
                inner: self.inner.create(name)?,
                gate: self.gate.clone(),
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
            Ok(Arc::new(GateDir {
                inner: self.inner.subdir(name)?,
                gate: self.gate.clone(),
            }))
        }
        fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
            Ok(self.inner.open_subdir(name)?.map(|inner| {
                Arc::new(GateDir {
                    inner,
                    gate: self.gate.clone(),
                }) as Arc<dyn Dir>
            }))
        }
        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
            Box::new(Ready(Some(
                self.inner
                    .begin_prepare(name, len)
                    .poll()
                    .unwrap_or_else(|| Err(io::Error::other("unexpected pending"))),
            )))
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

    struct PanicAfterCommit;
    impl Hooks<Brittle> for PanicAfterCommit {
        const AFTER_COMMIT: bool = true;
        fn after_commit(&mut self, _lsn: Lsn, _key: &[u8], facts: &[u64]) {
            if facts.contains(&SENTINEL) {
                panic!("after_commit exploded during grace");
            }
        }
    }

    let sync_gate = Arc::new(SyncGate::new());
    let root: Arc<dyn Dir> = Arc::new(GateDir {
        inner: disk().dir("data"),
        gate: sync_gate.clone(),
    });
    let app_gate = Arc::new(Gate::default());
    let runtime = Runtime::builder(Brittle { gate: app_gate })
        .partitions(1)
        .configure(|cfg| {
            cfg.shutdown_grace = Duration::from_secs(5);
        })
        .storage(DirStorage::new(root))
        .hooks(|_| PanicAfterCommit)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut sub = handle.subscribe("k");
    assert!(matches!(
        sub.recv_timeout(LONG).unwrap(),
        Some(Outcome::Subscribed { .. })
    ));
    let mut port = runtime.edge(|| {}).unwrap();

    sync_gate.close_and_arm();
    port.command(1, 1, Origin::key("k"), None, SENTINEL)
        .unwrap();
    port.flush();
    sync_gate.wait_hit();

    let shutdown_thread = std::thread::spawn(move || {
        runtime.shutdown();
    });

    // Wait until wind_down() has closed the partition queue and entered the grace loop.
    // Use wait_timeout so a probe that slipped into the queue just before close does not
    // block behind the gated WAL sync.
    let deadline = Instant::now() + LONG;
    loop {
        match handle.query("k", 0).wait_timeout(Duration::from_millis(20)) {
            Ok(Outcome::Refused(r)) if r.code == RefusalCode::ShuttingDown => break,
            Ok(other) => {
                assert!(
                    Instant::now() < deadline,
                    "shutdown did not close queue: last outcome {other:?}"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(_) => {
                assert!(
                    Instant::now() < deadline,
                    "shutdown did not close queue before deadline"
                );
            }
        }
    }

    sync_gate.open();
    shutdown_thread.join().unwrap();

    let mut seen_end = None;
    let end_deadline = Instant::now() + LONG;
    while Instant::now() < end_deadline {
        match sub.recv_timeout(Duration::from_millis(200)) {
            Ok(Some(Outcome::Push { .. })) => continue,
            Ok(other) => {
                seen_end = other;
                break;
            }
            Err(_) => continue,
        }
    }
    assert!(
        matches!(seen_end, Some(Outcome::Ended { .. })),
        "expected subscription to receive Outcome::Ended, got {seen_end:?}"
    );
    assert!(sub.recv_timeout(LONG).unwrap().is_none());

    let mut seen = Seen::new();
    until_answered(&mut port, &mut seen, 1, 1);
    assert_eq!(answers(&seen, 1, 1).len(), 1, "{seen:?}");

    let stopped = handle.health().stopped;
    assert_eq!(stopped.len(), 1, "expected panic record in health.stopped");
    assert!(
        stopped[0].1.contains("after_commit exploded during grace"),
        "unexpected stop reason: {:?}",
        stopped[0]
    );
}
