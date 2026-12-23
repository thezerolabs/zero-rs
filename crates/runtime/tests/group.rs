//! Runtimes that run as the replicas of a replication group, in one
//! process, with links that hand each message straight to the node it is
//! for.

use std::collections::{BTreeSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Call, DirStorage, GroupConfig, Inbound, LinkConfig, Outcome, PartitionStats, PeerLinks,
    QueryMode, ReplicaConfig, Runtime, RuntimeConfig, RuntimeError, System, SystemEvent,
    SystemFeed, TcpLinks,
};
use zr_cluster::{Body, DecodeError, Message, Versions};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, Committed, DecideCtx, DecodeOutcome, IdemKey, Lsn,
    PartitionId, Partitioner, QueryCtx, RefusalCode, RoutingSeed, Sink, SinkError, StoreError,
    Timestamp,
};
use zr_io::{Clock, Faults, SimClock, SimDisk};
use zr_testkit::HeldClock;
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};

/// The routing seed of the groups these tests start.
const GROUP_SEED: zr_core::RoutingSeed = zr_core::RoutingSeed::from_bytes([7; 16]);

const MS: u64 = 1_000_000;

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

/// A guard against a group that never settles: far longer than a loaded
/// machine keeps a group choosing its primary.
const SETTLE: Duration = Duration::from_secs(90);

/// Timers for a group that notices a lost primary quickly.
fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

/// The same, with primaries that answer queries under their backups'
/// leases.
fn quick_leases(c: &mut ReplicaConfig) {
    quick(c);
    c.query_mode = QueryMode::Lease;
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

enum Node {
    /// Not started yet: what is sent to it waits, up to a point, with the
    /// version it was encoded at.
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

/// The network of a group in one process. A node can be cut off from the
/// others and joined again.
struct Net {
    nodes: Mutex<Vec<Node>>,
    cut: Mutex<Vec<bool>>,
    /// Whether `views` is kept.
    noting: AtomicBool,
    /// Whether `SnapRequest` and `SnapChunk` messages are dropped in flight.
    dropping_snaps: AtomicBool,
    /// The highest view each node has sent a message in, once noted.
    views: Mutex<Vec<u64>>,
}

impl Net {
    fn new(n: usize) -> Arc<Net> {
        Arc::new(Net {
            nodes: Mutex::new((0..n).map(|_| Node::Waiting(VecDeque::new())).collect()),
            cut: Mutex::new(vec![false; n]),
            noting: AtomicBool::new(false),
            dropping_snaps: AtomicBool::new(false),
            views: Mutex::new(vec![0; n]),
        })
    }

    /// Notes from now on the view of every message sent; see
    /// [`Net::views`].
    fn note_views(&self) {
        self.noting.store(true, Ordering::SeqCst);
    }

    fn drop_snaps(&self, drop: bool) {
        self.dropping_snaps.store(drop, Ordering::SeqCst);
    }

    /// The highest view each node has sent a message in since
    /// [`Net::note_views`].
    fn views(&self) -> Vec<u64> {
        lock(&self.views).clone()
    }

    fn links(self: &Arc<Net>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(NetLinks {
            me,
            net: self.clone(),
        })
    }

    fn cut(&self, node: usize, cut: bool) {
        lock(&self.cut)[node] = cut;
    }

    /// Lets a node that stopped be started again: what is sent to it waits
    /// until it is.
    fn restart(&self, node: usize) {
        lock(&self.nodes)[node] = Node::Waiting(VecDeque::new());
    }
}

struct NetLinks {
    me: u16,
    net: Arc<Net>,
}

impl PeerLinks for NetLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        let waiting = {
            let mut nodes = lock(&self.net.nodes);
            let node = &mut nodes[usize::from(self.me)];
            let Node::Waiting(waiting) = std::mem::replace(node, Node::Running(inbound.clone()))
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
        // Noted even when the message is lost.
        let decoded = if self.net.noting.load(Ordering::SeqCst)
            || self.net.dropping_snaps.load(Ordering::SeqCst)
        {
            Message::decode_at(version, &message).ok()
        } else {
            None
        };
        if self.net.noting.load(Ordering::SeqCst)
            && let Some(ref message) = decoded
        {
            let mut views = lock(&self.net.views);
            let view = &mut views[usize::from(self.me)];
            *view = (*view).max(message.view);
        }
        if self.net.dropping_snaps.load(Ordering::SeqCst)
            && decoded.as_ref().is_some_and(|m| {
                matches!(m.body, Body::SnapRequest { .. } | Body::InstallSnap { .. })
            })
        {
            return false;
        }
        {
            let cut = lock(&self.net.cut);
            if cut[usize::from(self.me)] || cut.get(usize::from(to)).is_none_or(|&c| c) {
                return false;
            }
        }
        let inbound = {
            let mut nodes = lock(&self.net.nodes);
            match nodes.get_mut(usize::from(to)) {
                Some(Node::Running(inbound)) => inbound.clone(),
                Some(Node::Waiting(waiting)) if waiting.len() < 4096 => {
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
        lock(&self.net.nodes)[usize::from(self.me)] = Node::Stopped;
    }
}

/// A disk in memory whose writes take no time, which outlives the runtimes
/// that use it.
fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

/// A node of one partition, unless `change` says otherwise.
fn start(
    disk: &SimDisk,
    group: GroupConfig,
    links: Arc<dyn PeerLinks>,
    change: impl FnOnce(&mut RuntimeConfig),
) -> Result<Runtime<Ledger>, RuntimeError> {
    Runtime::builder(Ledger)
        .partitions(1)
        .configure(change)
        .storage(DirStorage::new(disk.dir("node")))
        .group(group, links)
        .start()
}

/// A group of `n` nodes on a network of its own, each started new.
fn group(
    n: u16,
    tune: fn(&mut ReplicaConfig),
    change: fn(&mut RuntimeConfig),
) -> (Arc<Net>, Vec<Option<Runtime<Ledger>>>) {
    group_on(Net::new(usize::from(n)), n, tune, change)
}

/// The same, on `net`.
fn group_on(
    net: Arc<Net>,
    n: u16,
    tune: fn(&mut ReplicaConfig),
    change: fn(&mut RuntimeConfig),
) -> (Arc<Net>, Vec<Option<Runtime<Ledger>>>) {
    let nodes = (0..n)
        .map(|me| {
            let mut cfg = GroupConfig::new(7, me, n, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = tune;
            Some(start(&disk(), cfg, net.links(me), change).unwrap())
        })
        .collect();
    (net, nodes)
}

/// Sends a request to the group as a client that follows refusals would:
/// to the node it was pointed at, or else to the next one, until one
/// answers it, before `deadline`. Returns the node that did, and the
/// outcome.
fn ask(
    nodes: &[Option<Runtime<Ledger>>],
    deadline: Instant,
    mut send: impl FnMut(&Runtime<Ledger>) -> Outcome<Ledger>,
) -> (usize, Outcome<Ledger>) {
    let mut at = 0;
    loop {
        assert!(Instant::now() < deadline, "no node took the request");
        let Some(node) = nodes[at].as_ref() else {
            at = (at + 1) % nodes.len();
            continue;
        };
        let outcome = send(node);
        let Outcome::Refused(refusal) = &outcome else {
            return (at, outcome);
        };
        match refusal.code {
            RefusalCode::NotLeader => match refusal.leader {
                Some(leader)
                    if usize::from(leader) != at && nodes[usize::from(leader)].is_some() =>
                {
                    at = usize::from(leader);
                }
                _ => {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(2));
                }
            },
            RefusalCode::Overloaded | RefusalCode::Stopped | RefusalCode::ShuttingDown => {
                at = (at + 1) % nodes.len();
                std::thread::sleep(Duration::from_millis(2));
            }
            _ => panic!("unexpected refusal {refusal:?}"),
        }
    }
}

/// The answer to a call, which must come within [`PATIENCE`]: a group
/// that stalls fails the test instead of hanging it.
fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("no answer within {PATIENCE:?}"))
}

fn deposit(nodes: &[Option<Runtime<Ledger>>], key: &str, idem: u128, amount: u64) -> (usize, u64) {
    deposit_until(nodes, key, idem, amount, Instant::now() + PATIENCE)
}

/// The same, taken by a node until `deadline`.
fn deposit_until(
    nodes: &[Option<Runtime<Ledger>>],
    key: &str,
    idem: u128,
    amount: u64,
    deadline: Instant,
) -> (usize, u64) {
    let (at, outcome) = ask(nodes, deadline, |node| {
        answered(
            node.handle()
                .command_once(key, IdemKey(idem), Command::Deposit(amount)),
        )
    });
    match outcome {
        Outcome::Accepted {
            reply: Balance(balance),
            ..
        } => (at, balance),
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    }
}

fn balance(nodes: &[Option<Runtime<Ledger>>], key: &str) -> (usize, u64) {
    balance_until(nodes, key, Instant::now() + PATIENCE)
}

/// The same, answered by a node until `deadline`.
fn balance_until(nodes: &[Option<Runtime<Ledger>>], key: &str, deadline: Instant) -> (usize, u64) {
    let (at, outcome) = ask(nodes, deadline, |node| {
        answered(node.handle().query(key, Query::Balance))
    });
    match outcome {
        Outcome::Answer {
            answer: Answer(balance),
            ..
        } => (at, balance),
        other => panic!("expected an answer, got {other:?}"),
    }
}

#[test]
fn a_group_of_three_keeps_what_it_acknowledged_when_its_primary_stops() {
    let (_net, mut nodes) = group(3, quick, |_| {});
    let mut primary = 0;
    for i in 1..=10u64 {
        let (at, now) = deposit(&nodes, "alice", u128::from(i), i);
        assert_eq!(now, i * (i + 1) / 2);
        primary = at;
    }
    assert_eq!(balance(&nodes, "alice"), (primary, 55));

    // A backup refuses, and names a primary other than itself.
    let backup = (primary + 1) % 3;
    let outcome = nodes[backup]
        .as_ref()
        .unwrap()
        .handle()
        .command("alice", Command::Deposit(1))
        .wait();
    match outcome {
        Outcome::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::NotLeader);
            assert_ne!(refusal.leader.map(usize::from), Some(backup));
        }
        other => panic!("a backup took a command: {other:?}"),
    }

    nodes[primary].take().unwrap().shutdown();
    let (next, now) = deposit(&nodes, "alice", 11, 5);
    assert_ne!(next, primary);
    assert_eq!(now, 60, "the new primary has every acknowledged deposit");
    // A deposit sent again with its key is not decided twice.
    assert_eq!(deposit(&nodes, "alice", 11, 5).1, 60);
    assert_eq!(balance(&nodes, "alice").1, 60);
}

/// Whether the running nodes were all in one view from `before` to
/// `after`, two readings of [`Net::views`]: the lowest view one of them had
/// sent in at the first is the highest any had at the second. A node's view
/// only grows and is never below one it has sent in, and a primary commits
/// a command, or answers a query under its lease, only on
/// acknowledgements its backups sent in its own view. So a command taken
/// and a query answered between the two readings were both taken in that
/// one view, whose primary is one node.
fn one_view(nodes: &[Option<Runtime<Ledger>>], before: &[u64], after: &[u64]) -> bool {
    let running = || (0..nodes.len()).filter(|&i| nodes[i].is_some());
    running().map(|i| before[i]).min() == running().map(|i| after[i]).max()
}

/// Checks that a query is answered with every deposit acknowledged so far,
/// `now`, and by the primary: the node that took a deposit, `at`, when the
/// nodes were all in one view from `before`, read before the deposit, to
/// the answer. A loaded machine that leaves a replica unrun for longer
/// than its election timeout makes the group choose again, and the node
/// that took a deposit may then no longer be the primary; a deposit of
/// nothing, with a key of its own from `idem`, then finds the primary
/// again, until a deposit and a query pass in one view. Returns the
/// primary.
fn answered_by_the_primary(
    nodes: &[Option<Runtime<Ledger>>],
    net: &Net,
    mut before: Vec<u64>,
    mut at: usize,
    now: u64,
    idem: &mut u128,
) -> usize {
    const MAX_RETRIES: usize = 16;
    let initial_views = before.clone();
    let mut total_retries = 0usize;
    let deadline = Instant::now() + SETTLE;
    loop {
        let (by, answer) = balance_until(nodes, "alice", deadline);
        assert_eq!(answer, now, "a query missed an acknowledged deposit");
        let after = net.views();
        if one_view(nodes, &before, &after) {
            assert_eq!(by, at, "a node other than the primary answered a query");
            let max_view_delta = after
                .iter()
                .zip(&initial_views)
                .map(|(cur, start)| cur.saturating_sub(*start))
                .max()
                .unwrap_or(0);
            println!(
                "answered_by_the_primary: total_retries={total_retries} max_view_delta={max_view_delta}"
            );
            assert!(
                total_retries <= MAX_RETRIES,
                "answered_by_the_primary exceeded retry bound ({total_retries} > {MAX_RETRIES})"
            );
            return at;
        }
        total_retries += 1;
        assert!(
            total_retries <= MAX_RETRIES,
            "answered_by_the_primary exceeded retry bound ({total_retries} > {MAX_RETRIES})"
        );
        assert!(
            Instant::now() < deadline,
            "the group never kept one view for a deposit and a query"
        );
        before = after;
        *idem += 1;
        let (taken, balance) = deposit_until(nodes, "alice", *idem, 0, deadline);
        assert_eq!(balance, now);
        at = taken;
    }
}

#[test]
fn a_group_under_leases_answers_queries_and_keeps_what_it_acknowledged_when_its_primary_stops() {
    let net = Net::new(3);
    net.note_views();
    let (net, mut nodes) = group_on(net, 3, quick_leases, |_| {});
    let mut primary = 0;
    // The keys of the deposits of nothing that find the primary again.
    let mut idem = 1000;
    for i in 1..=10u64 {
        let before = net.views();
        let (at, now) = deposit_until(&nodes, "alice", u128::from(i), i, Instant::now() + SETTLE);
        assert_eq!(now, i * (i + 1) / 2);
        // Answered by the primary, with every deposit acknowledged so far.
        primary = answered_by_the_primary(&nodes, &net, before, at, now, &mut idem);
    }
    nodes[primary].take().unwrap().shutdown();
    let before = net.views();
    let (next, now) = deposit_until(&nodes, "alice", 11, 5, Instant::now() + SETTLE);
    assert_ne!(next, primary);
    assert_eq!(now, 60, "the new primary has every acknowledged deposit");
    answered_by_the_primary(&nodes, &net, before, next, 60, &mut idem);
}

#[test]
fn a_subscriber_of_a_primary_that_steps_down_is_told_its_subscription_ended() {
    let (net, nodes) = group(3, quick, |_| {});
    let (primary, _) = deposit(&nodes, "bob", 1, 1);
    let mut sub = nodes[primary].as_ref().unwrap().handle().subscribe("bob");
    match sub.recv_timeout(PATIENCE) {
        Ok(Some(Outcome::Subscribed { .. })) => {}
        other => panic!("expected the subscription to start, got {other:?}"),
    }
    deposit(&nodes, "bob", 2, 2);
    match sub.recv_timeout(PATIENCE) {
        Ok(Some(Outcome::Push { .. })) => {}
        other => panic!("expected the deposit's item, got {other:?}"),
    }

    // Cut off, the primary is replaced; joined again, it learns of it.
    net.cut(primary, true);
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(
            Instant::now() < deadline,
            "no other node became the primary"
        );
        let found = (0..3).filter(|&i| i != primary).find(|&i| {
            matches!(
                nodes[i]
                    .as_ref()
                    .unwrap()
                    .handle()
                    .command_once("bob", IdemKey(3), Command::Deposit(3))
                    .wait(),
                Outcome::Accepted { .. }
            )
        });
        if found.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    net.cut(primary, false);
    let ended = loop {
        match sub.recv_timeout(PATIENCE) {
            Ok(Some(Outcome::Push { .. })) => continue,
            Ok(Some(Outcome::Ended { refusal, .. })) => break refusal,
            other => panic!("expected the subscription to end, got {other:?}"),
        }
    };
    assert_eq!(ended.code, RefusalCode::NotLeader);
    assert!(sub.is_ended());
    assert_eq!(balance(&nodes, "bob").1, 6);
}

#[test]
fn a_replica_asleep_is_woken_by_its_disk_and_its_peers_and_never_waits_for_a_tick() {
    // Timers so long that a request that waited for one would show: the
    // replicas tick every few seconds and sleep up to half a minute.
    fn slow(c: &mut ReplicaConfig) {
        c.heartbeat = 10_000 * MS;
        c.election_timeout = 20_000 * MS;
        c.request_timeout = 10_000 * MS;
    }
    fn sleepy(cfg: &mut RuntimeConfig) {
        cfg.spin = 1;
        cfg.max_sleep = Duration::from_secs(30);
    }
    let began = Instant::now();
    let (_net, nodes) = group(3, slow, sleepy);
    // A new group chooses its first primary as its messages arrive, without
    // waiting for a timer.
    let mut primary = 0;
    for i in 1..=20u64 {
        let (at, now) = deposit(&nodes, "carol", u128::from(i), 1);
        assert_eq!(now, i);
        primary = at;
    }
    assert_eq!(balance(&nodes, "carol"), (primary, 20));
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "the group took {:?}: something waited for a tick",
        began.elapsed()
    );
    let handle = nodes[primary].as_ref().unwrap().handle();
    assert!(handle.sleeps(0).parked > 0, "the primary never slept");

    // Asleep for up to half a minute, every node ends at once when it is
    // shut down.
    let stopping = Instant::now();
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
    assert!(
        stopping.elapsed() < Duration::from_secs(5),
        "the shutdown took {:?}: something waited for a sleep to end",
        stopping.elapsed()
    );
}

#[test]
fn a_new_group_whose_clock_stands_still_forms_and_commits_and_answers_without_a_tick() {
    // The replicas run on the runtime's clock, which never moves here: no
    // replica's tick ever falls due, and no engine's timer fires. Whatever
    // needed one would wait for good, and the test would fail on its
    // patience.
    let clock = SimClock::new(1_000_000_000);
    let net = Net::new(3);
    let nodes: Vec<Option<Runtime<Ledger>>> = (0..3u16)
        .map(|me| {
            let mut cfg = GroupConfig::new(7, me, 3, GROUP_SEED);
            cfg.new_group = true;
            let runtime = Runtime::builder(Ledger)
                .partitions(1)
                .clock(Arc::new(clock.clone()))
                .storage(DirStorage::new(disk().dir("node")))
                .group(cfg, net.links(me))
                .start()
                .unwrap();
            Some(runtime)
        })
        .collect();
    let mut primary = 0;
    for i in 1..=20u64 {
        let (at, now) = deposit(&nodes, "dave", u128::from(i), i);
        assert_eq!(now, i * (i + 1) / 2);
        primary = at;
    }
    assert_eq!(balance(&nodes, "dave"), (primary, 210));
    assert_eq!(clock.now(), 0, "the clock never moved");
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn a_replica_places_keys_with_its_groups_seed_and_one_given_another_is_refused_by_name() {
    const OTHER: RoutingSeed = RoutingSeed::from_bytes([9; 16]);
    let disk = disk();
    // Each start has a network of its own: one that has stopped is not
    // started again.
    let begin = |seed: RoutingSeed, new_group: bool| {
        let mut cfg = GroupConfig::new(9, 0, 1, seed);
        cfg.new_group = new_group;
        cfg.tune = quick;
        Runtime::builder(Ledger)
            .partitions(4)
            .storage(DirStorage::new(disk.dir("node")))
            .group(cfg, Net::new(1).links(0))
            .start()
    };
    let placed = Partitioner::new(4, GROUP_SEED);
    let check = |node: &Runtime<Ledger>, when: &str| {
        let handle = node.handle();
        for key in (0..1000).map(|i| format!("key-{i}")) {
            assert_eq!(
                handle.partition_of(key.as_bytes()),
                placed.partition_of(key.as_bytes()),
                "{when}: {key}"
            );
        }
    };
    let node = begin(GROUP_SEED, true).unwrap();
    check(&node, "started new");
    node.shutdown();

    // Its storage keeps the group's seed: a node given another is refused,
    // and told which.
    for (seed, named) in [
        (OTHER, format!("{:016x}", OTHER.fingerprint())),
        (RoutingSeed::NONE, "no routing seed".to_string()),
    ] {
        match begin(seed, false) {
            Err(RuntimeError::Storage(StoreError::Invalid(why))) => {
                assert!(
                    why.contains(&format!("{:016x}", GROUP_SEED.fingerprint())),
                    "{why}"
                );
                assert!(why.contains(&named), "{why}");
            }
            Err(other) => panic!("the wrong error: {other}"),
            Ok(_) => panic!("started with another seed than its storage keeps"),
        }
    }
    let node = begin(GROUP_SEED, false).unwrap();
    check(&node, "started again");
    node.shutdown();
}

#[test]
fn a_group_of_one_keeps_what_it_acknowledged_across_a_restart() {
    let disk = disk();
    let net = Net::new(1);
    let mut cfg = GroupConfig::new(9, 0, 1, GROUP_SEED);
    cfg.new_group = true;
    cfg.tune = quick;
    let node = start(&disk, cfg.clone(), net.links(0), |_| {}).unwrap();
    let nodes = vec![Some(node)];
    for i in 1..=5u64 {
        assert_eq!(deposit(&nodes, "dan", u128::from(i), 2).1, 2 * i);
    }
    for node in nodes {
        node.unwrap().shutdown();
    }

    // Started again, with `new_group` still set: the replica is formatted
    // already, so it starts from its disk.
    let net = Net::new(1);
    let node = start(&disk, cfg, net.links(0), |_| {}).unwrap();
    let nodes = vec![Some(node)];
    assert_eq!(balance(&nodes, "dan").1, 10);
    assert_eq!(deposit(&nodes, "dan", 6, 1).1, 11);
    // A deposit sent again with a key from before the restart gets the
    // answer it got then, and is not decided again.
    assert_eq!(deposit(&nodes, "dan", 3, 2).1, 6);
    assert_eq!(balance(&nodes, "dan").1, 11);
}

fn reminded(node: &Runtime<Ledger>, key: &str) -> u64 {
    match answered(node.handle().query(key, Query::Reminded)) {
        Outcome::Answer {
            answer: Answer(n), ..
        } => n,
        other => panic!("expected an answer, got {other:?}"),
    }
}

#[test]
fn a_reminder_set_by_a_command_sent_after_a_replica_read_the_time_does_not_come_early() {
    // As on a single node: the replica's thread reads the time and is then
    // held up while the command that sets the reminder is sent.
    let clock = HeldClock::new(SimClock::new(1_000_000_000));
    let net = Net::new(1);
    let mut cfg = GroupConfig::new(9, 0, 1, GROUP_SEED);
    cfg.new_group = true;
    cfg.tune = quick;
    let node = Runtime::builder(Ledger)
        .partitions(1)
        .clock(Arc::new(clock.clone()))
        .storage(DirStorage::new(disk().dir("node")))
        .group(cfg, net.links(0))
        .start()
        .unwrap();
    let nodes = vec![Some(node)];
    // The group has formed and its engine takes commands.
    assert_eq!(deposit(&nodes, "alice", 1, 1).1, 1);
    let node = nodes[0].as_ref().unwrap();
    assert_eq!(reminded(node, "alice"), 0);

    clock.hold_next("zr-part-0");
    assert!(clock.wait_held(PATIENCE), "the replica never read the time");
    clock.sim().advance(5 * MS);
    let sent = clock.sim().wall();
    let set = node.handle().command(
        "alice",
        Command::Remind {
            id: 1,
            after: 30 * MS,
            note: b"tea".to_vec(),
        },
    );
    clock.release();
    match answered(set) {
        Outcome::Accepted { .. } => {}
        other => panic!("expected the reminder to be set, got {other:?}"),
    }

    clock.sim().advance(30 * MS - 1);
    for _ in 0..2 {
        assert_eq!(
            reminded(node, "alice"),
            0,
            "the reminder came before its time: sent at {}, it came by {}, before {}",
            sent.0,
            clock.sim().wall().0,
            sent.0 + 30 * MS
        );
    }
    clock.sim().advance(1);
    let deadline = Instant::now() + PATIENCE;
    while reminded(node, "alice") == 0 {
        assert!(Instant::now() < deadline, "the reminder never came");
        std::thread::sleep(Duration::from_millis(1));
    }
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn a_reminder_set_by_a_later_command_of_a_replicas_turn_does_not_come_early() {
    // As on a single node: the replica reads the time again for a first
    // command and is held there while the command that sets the reminder
    // is sent, which the same turn takes.
    let clock = HeldClock::new(SimClock::new(1_000_000_000));
    let net = Net::new(1);
    let mut cfg = GroupConfig::new(9, 0, 1, GROUP_SEED);
    cfg.new_group = true;
    cfg.tune = quick;
    let node = Runtime::builder(Ledger)
        .partitions(1)
        .clock(Arc::new(clock.clone()))
        .storage(DirStorage::new(disk().dir("node")))
        .group(cfg, net.links(0))
        .start()
        .unwrap();
    let nodes = vec![Some(node)];
    assert_eq!(deposit(&nodes, "alice", 1, 1).1, 1);
    let node = nodes[0].as_ref().unwrap();
    assert_eq!(reminded(node, "alice"), 0);

    clock.hold_next("zr-part-0");
    assert!(clock.wait_held(PATIENCE), "the replica never read the time");
    let first = node.handle().command("alice", Command::Touch);
    clock.hold_next("zr-part-0");
    clock.release();
    assert!(
        clock.wait_held(PATIENCE),
        "the replica did not read the time again for the first command"
    );
    clock.sim().advance(5 * MS);
    let sent = clock.sim().wall();
    let set = node.handle().command(
        "alice",
        Command::Remind {
            id: 1,
            after: 30 * MS,
            note: b"tea".to_vec(),
        },
    );
    clock.release();
    for (what, call) in [("touch", first), ("reminder", set)] {
        match answered(call) {
            Outcome::Accepted { .. } => {}
            other => panic!("expected the {what} to be accepted, got {other:?}"),
        }
    }

    clock.sim().advance(30 * MS - 1);
    for _ in 0..2 {
        assert_eq!(
            reminded(node, "alice"),
            0,
            "the reminder came before its time: sent at {}, it came by {}, before {}",
            sent.0,
            clock.sim().wall().0,
            sent.0 + 30 * MS
        );
    }
    clock.sim().advance(1);
    let deadline = Instant::now() + PATIENCE;
    while reminded(node, "alice") == 0 {
        assert!(Instant::now() < deadline, "the reminder never came");
        std::thread::sleep(Duration::from_millis(1));
    }
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

/// How often the store of a node's one partition found no room at a start
/// to copy the file of its last batch.
fn uncopied(nodes: &[Option<Runtime<Ledger>>]) -> u64 {
    let node = nodes[0].as_ref().expect("the node");
    let counted = node.handle().stats_snapshot(0).expect("the partition");
    counted
        .group
        .as_deref()
        .expect("a replica of a group")
        .disk
        .uncopied
}

#[test]
fn a_restart_on_a_full_disk_counts_the_copy_of_the_last_batch_it_had_no_room_for() {
    let disk = disk();
    let net = Net::new(1);
    let mut cfg = GroupConfig::new(9, 0, 1, GROUP_SEED);
    cfg.new_group = true;
    cfg.tune = quick;
    let node = start(&disk, cfg.clone(), net.links(0), |_| {}).unwrap();
    let nodes = vec![Some(node)];
    assert_eq!(deposit(&nodes, "gus", 1, 3).1, 3);
    assert_eq!(uncopied(&nodes), 0);
    for node in nodes {
        node.unwrap().shutdown();
    }

    // Started again on a disk with no room left: the first start of a log
    // with batches in it has no spare file to copy the last batch into.
    disk.set_room(Some(0));
    let net = Net::new(1);
    let node = start(&disk, cfg, net.links(0), |_| {});
    disk.set_room(None);
    let nodes = vec![Some(node.unwrap())];
    assert_eq!(uncopied(&nodes), 1);
    assert_eq!(deposit(&nodes, "gus", 2, 4).1, 7);
}

#[test]
fn a_node_whose_superblock_is_gone_is_never_formatted_as_a_new_group() {
    let disk = disk();
    let mut cfg = GroupConfig::new(7, 0, 1, GROUP_SEED);
    cfg.new_group = true;
    cfg.tune = quick;
    let net = Net::new(1);
    let nodes = vec![Some(
        start(&disk, cfg.clone(), net.links(0), |_| {}).unwrap(),
    )];
    assert_eq!(deposit(&nodes, "fay", 1, 4).1, 4);
    for node in nodes {
        node.unwrap().shutdown();
    }

    // Both superblock files are lost, the batches are not: formatting would
    // forget the views the replica voted in, so the start is refused, and the
    // node has to recover from the others.
    let meta = disk
        .dir("node")
        .subdir("p0000")
        .and_then(|p| p.subdir("replica"))
        .and_then(|r| r.subdir("meta"))
        .unwrap();
    meta.remove(zr_wal::SUPERBLOCK_NAME).unwrap();
    meta.remove(zr_wal::SUPERBLOCK_TWIN_NAME).unwrap();
    let net = Net::new(1);
    match start(&disk, cfg, net.links(0), |_| {}) {
        Err(RuntimeError::Config(why)) => assert!(why.contains("holds data"), "{why}"),
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("a replica that lost its superblock was formatted afresh"),
    }
}

#[test]
fn a_node_that_lost_its_first_superblock_file_starts_from_its_twin_and_keeps_its_data() {
    let disk = disk();
    let mut cfg = GroupConfig::new(7, 0, 1, GROUP_SEED);
    cfg.new_group = true;
    cfg.tune = quick;
    let net = Net::new(1);
    let nodes = vec![Some(
        start(&disk, cfg.clone(), net.links(0), |_| {}).unwrap(),
    )];
    assert_eq!(deposit(&nodes, "fay", 1, 4).1, 4);
    for node in nodes {
        node.unwrap().shutdown();
    }

    let meta = disk
        .dir("node")
        .subdir("p0000")
        .and_then(|p| p.subdir("replica"))
        .and_then(|r| r.subdir("meta"))
        .unwrap();
    meta.remove(zr_wal::SUPERBLOCK_NAME).unwrap();
    let net = Net::new(1);
    let nodes = vec![Some(start(&disk, cfg, net.links(0), |_| {}).unwrap())];
    assert_eq!(balance(&nodes, "fay").1, 4);
    assert_eq!(deposit(&nodes, "fay", 2, 3).1, 7);
    assert!(meta.exists(zr_wal::SUPERBLOCK_NAME).unwrap());
    for node in nodes {
        node.unwrap().shutdown();
    }
}

/// Where the replica of partition 0 keeps a directory of `name`, as the
/// simulated disk names it.
fn replica_path(name: &str) -> String {
    format!("node/p0000/replica/{name}")
}

/// Every write of the superblock makes an empty file, its mark (D516). A
/// node whose superblock directory refuses one is refused at its start,
/// with an error that names the superblock, rather than start and stop its
/// replica at the first write of the superblock, which may come long after.
/// Once the directory takes files again, the node starts and has what it
/// had.
#[test]
fn a_node_whose_superblock_directory_refuses_an_empty_file_is_refused_at_its_start_naming_it() {
    let disk = disk();
    let mut cfg = GroupConfig::new(7, 0, 1, GROUP_SEED);
    cfg.new_group = true;
    cfg.tune = quick;
    let net = Net::new(1);
    let nodes = vec![Some(
        start(&disk, cfg.clone(), net.links(0), |_| {}).unwrap(),
    )];
    assert_eq!(deposit(&nodes, "ivy", 1, 4).1, 4);
    for node in nodes {
        node.unwrap().shutdown();
    }

    disk.fail_next_creates_in(&replica_path("meta"), 1_000);
    for _ in 0..2 {
        let net = Net::new(1);
        match start(&disk, cfg.clone(), net.links(0), |_| {}) {
            Err(e) => {
                let text = e.to_string();
                assert!(text.contains("superblock"), "{text}");
                assert!(text.contains("empty file"), "{text}");
            }
            Ok(_) => panic!("a node started in a directory that refuses an empty file"),
        }
    }

    disk.fail_next_creates_in(&replica_path("meta"), 0);
    let net = Net::new(1);
    let nodes = vec![Some(start(&disk, cfg, net.links(0), |_| {}).unwrap())];
    assert_eq!(balance(&nodes, "ivy").1, 4);
    assert_eq!(deposit(&nodes, "ivy", 2, 3).1, 7);
}

/// A directory of the replica that starts refusing files after the start
/// stops the replica at the first write that needs one. Health says which
/// write failed and the error the store had, not only that a write failed.
#[test]
fn a_replica_stopped_by_a_failed_write_says_in_health_which_write_failed_and_how() {
    let disk = disk();
    let mut cfg = GroupConfig::new(7, 0, 1, GROUP_SEED);
    cfg.new_group = true;
    cfg.tune = quick;
    let net = Net::new(1);
    let nodes = vec![Some(start(&disk, cfg, net.links(0), |_| {}).unwrap())];
    assert_eq!(deposit(&nodes, "jem", 1, 4).1, 4);

    disk.fail_next_creates_in(&replica_path("batches"), 1_000);
    let node = nodes[0].as_ref().expect("the node");
    let outcome = node
        .handle()
        .command_once("jem", IdemKey(2), Command::Deposit(3))
        .wait();
    assert!(
        !matches!(outcome, Outcome::Accepted { .. }),
        "a deposit whose batch cannot be written was accepted: {outcome:?}"
    );
    let deadline = Instant::now() + PATIENCE;
    let reason = loop {
        if let Some((_, reason)) = node.health().stopped.first() {
            break reason.clone();
        }
        assert!(Instant::now() < deadline, "the replica did not stop");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(reason.starts_with("the replica stopped: "), "{reason}");
    assert!(reason.contains("the append of a batch"), "{reason}");
    assert!(reason.contains("simulated create failure"), "{reason}");
    for node in nodes {
        node.unwrap().shutdown();
    }
}

#[test]
fn a_group_is_refused_without_hooks_to_clone_or_with_a_settings_mistake() {
    let net = Net::new(3);
    let started = Runtime::builder(Ledger)
        .memory()
        .group(GroupConfig::new(7, 0, 3, GROUP_SEED), net.links(0))
        .hooks(|_| ())
        .start();
    assert!(matches!(started, Err(RuntimeError::Config(_))));

    let mut even = GroupConfig::new(7, 0, 2, GROUP_SEED);
    even.new_group = true;
    let started = start(&disk(), even, net.links(0), |_| {});
    assert!(matches!(started, Err(RuntimeError::Config(_))));

    let started = start(
        &disk(),
        GroupConfig::new(0, 0, 3, GROUP_SEED),
        net.links(0),
        |_| {},
    );
    assert!(matches!(started, Err(RuntimeError::Config(_))));

    // Zero blob copier bounds are refused when a blob store is attached.
    let mut bad_blobs = GroupConfig::new(7, 0, 3, GROUP_SEED);
    bad_blobs.new_group = true;
    bad_blobs.blob_offers = 0;
    let started = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .group(bad_blobs, net.links(0))
        .start();
    match started {
        Err(RuntimeError::Config(why)) => assert!(why.contains("blob"), "{why}"),
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("zero blob_offers should be refused"),
    }

    // A valid group accepts a blob store and replicates uploads over peer links.
    let mut ok_blobs = GroupConfig::new(7, 0, 3, GROUP_SEED);
    ok_blobs.new_group = true;
    let rt = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .group(ok_blobs, Net::new(3).links(0))
        .start()
        .expect("a valid group accepts a blob store");
    assert!(rt.health().blobs_whole);
    assert_eq!(rt.health().blobs_wanted, 0);
    rt.shutdown();
}

#[test]
fn a_group_of_three_over_tcp_on_one_machine_decides_for_every_partition() {
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut links = Vec::new();
    let nodes: Vec<Option<Runtime<Ledger>>> = listeners
        .into_iter()
        .enumerate()
        .map(|(me, listener)| {
            let me = me as u16;
            let tcp = Arc::new(
                TcpLinks::new(me, listener, peers.clone(), LinkConfig::default()).unwrap(),
            );
            links.push(tcp.clone());
            let mut cfg = GroupConfig::new(11, me, 3, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = quick;
            Some(start(&disk(), cfg, tcp, |c| c.partitions = 4).unwrap())
        })
        .collect();
    // Two accounts in each of the four partitions.
    let handle = nodes[0].as_ref().unwrap().handle();
    let keys: Vec<String> = (0..4)
        .flat_map(|partition| {
            (0..)
                .map(|i| format!("account-{i}"))
                .filter(|key| handle.partition_of(key.as_bytes()) == partition)
                .take(2)
                .collect::<Vec<_>>()
        })
        .collect();
    let mut sums = vec![0u64; keys.len()];
    for i in 0..64u64 {
        let at = (i % keys.len() as u64) as usize;
        sums[at] += i;
        assert_eq!(deposit(&nodes, &keys[at], u128::from(i) + 1, i).1, sums[at]);
    }
    for (key, sum) in keys.iter().zip(sums) {
        assert_eq!(balance(&nodes, key).1, sum);
    }
    drop(nodes);
    for tcp in links {
        let stats = tcp.stats();
        assert!(stats.sent > 0 && stats.received > 0, "{stats:?}");
    }
}

/// An application that panics when it is asked to decide thirteen.
struct Fragile;

impl App for Fragile {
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
        assert!(*command != 13, "thirteen is unlucky");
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

/// Sends `command` for the key `k` with the idempotency key `idem` to each
/// node but `skip` in turn until one accepts it. Returns that node and its
/// reply.
fn accepted_by(
    nodes: &[Runtime<Fragile>],
    skip: Option<usize>,
    idem: u128,
    command: u64,
) -> (usize, u64) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "no node took {command}");
        for (at, node) in nodes.iter().enumerate() {
            if Some(at) == skip {
                continue;
            }
            let outcome = node
                .handle()
                .command_once("k", IdemKey(idem), command)
                .wait();
            if let Outcome::Accepted { reply, .. } = outcome {
                return (at, reply);
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_replica_whose_application_panics_leaves_its_group_which_goes_on_without_it() {
    let net = Net::new(3);
    let nodes: Vec<Runtime<Fragile>> = (0..3)
        .map(|me| {
            let mut cfg = GroupConfig::new(7, me, 3, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = quick;
            Runtime::builder(Fragile)
                .partitions(1)
                .storage(DirStorage::new(disk().dir("node")))
                .group(cfg, net.links(me))
                .start()
                .unwrap()
        })
        .collect();
    let (primary, reply) = accepted_by(&nodes, None, 1, 5);
    assert_eq!(reply, 5);

    // The request that hit the panic still gets its answer, and the
    // replica takes no further part.
    let handle = nodes[primary].handle();
    match handle.command("k", 13).wait() {
        Outcome::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::Internal),
        other => panic!("expected the panic to be reported, got {other:?}"),
    }
    match handle.command("k", 1).wait() {
        Outcome::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Stopped);
            assert!(
                refusal.detail.contains("thirteen is unlucky"),
                "{}",
                refusal.detail
            );
        }
        other => panic!("a replica that left decided {other:?}"),
    }
    assert_eq!(nodes[primary].health().stopped.len(), 1);

    // The other two choose a primary between them, which has what the
    // group committed before.
    let (next, reply) = accepted_by(&nodes, Some(primary), 2, 2);
    assert_ne!(next, primary);
    assert_eq!(reply, 7);
    for node in nodes {
        node.shutdown();
    }
}

/// The directory of what node's replica of partition 0 keeps on `disk`.
fn replica_dir(disk: &SimDisk, name: &str) -> Arc<dyn zr_io::Dir> {
    disk.dir("node")
        .subdir("p0000")
        .and_then(|p| p.subdir("replica"))
        .and_then(|r| r.subdir(name))
        .unwrap()
}

/// What the superblock of a node that has stopped says.
fn superblock(disk: &SimDisk) -> zr_wal::SuperblockState {
    *zr_wal::Superblock::open_with_area(replica_dir(disk, "meta"))
        .unwrap()
        .state()
}

/// The first position of every batch a node's replica holds on `disk`.
fn batches(disk: &SimDisk) -> Vec<u64> {
    let mut firsts: Vec<u64> = replica_dir(disk, "batches")
        .list()
        .unwrap()
        .iter()
        .filter_map(|name| zr_store::batches::batch_of(name))
        .collect();
    firsts.sort_unstable();
    firsts
}

/// Snapshots every few records, so that the log is released often.
fn often(cfg: &mut RuntimeConfig) {
    cfg.snapshot_every = 8;
}

#[test]
fn a_group_that_takes_snapshots_serves_many_times_more_batches_than_its_log_may_hold() {
    // A log of at most 32 batches: without its release, the primary would
    // refuse every append past the 32nd.
    fn small(c: &mut ReplicaConfig) {
        quick(c);
        c.max_batches = 32;
        c.release_step = 4;
    }
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    let nodes: Vec<Option<Runtime<Ledger>>> = (0..3u16)
        .map(|me| {
            let mut cfg = GroupConfig::new(7, me, 3, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = small;
            Some(start(&disks[usize::from(me)], cfg, net.links(me), often).unwrap())
        })
        .collect();
    for i in 1..=400u64 {
        assert_eq!(deposit(&nodes, "erin", u128::from(i), 1).1, i);
    }
    assert_eq!(balance(&nodes, "erin").1, 400);
    for node in nodes.into_iter().flatten() {
        assert!(node.health().followers.is_empty());
        node.shutdown();
    }
    // Every replica released the front of its log, behind a snapshot, and
    // its superblock says where the log now starts. (A release the shutdown
    // cut short leaves files before that, which the next start removes.)
    for disk in &disks {
        let state = superblock(disk);
        assert!(state.base.0 > 300, "{state:?}");
        let kept = batches(disk)
            .into_iter()
            .filter(|&first| first > state.base.0);
        assert!(kept.count() <= 32);
    }
}

#[test]
fn a_group_whose_log_cannot_hold_two_stretches_between_snapshots_is_refused() {
    fn small(c: &mut ReplicaConfig) {
        c.max_batches = 32;
    }
    let net = Net::new(1);
    let config = || {
        let mut cfg = GroupConfig::new(7, 0, 1, GROUP_SEED);
        cfg.new_group = true;
        cfg.tune = small;
        cfg
    };
    match start(&disk(), config(), net.links(0), |c| c.snapshot_every = 17) {
        Err(RuntimeError::Config(why)) => assert!(why.contains("snapshot_every"), "{why}"),
        Err(e) => panic!("refused for another reason: {e}"),
        Ok(_) => panic!("a log of 32 batches was taken with snapshots every 17 records"),
    }
    let node = start(&disk(), config(), net.links(0), |c| c.snapshot_every = 16).unwrap();
    node.shutdown();
}

/// A sink that takes nothing until it is let go, refusing every delivery
/// before then, and keeps the position of every record it took.
#[derive(Clone, Default)]
struct Held {
    taken: Arc<Mutex<Vec<Lsn>>>,
    open: Arc<AtomicBool>,
}

impl Sink for Held {
    fn name(&self) -> &str {
        "held"
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(lock(&self.taken).last().copied().unwrap_or(Lsn::ZERO))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        if !self.open.load(Ordering::SeqCst) {
            return Err(SinkError("not yet".to_string()));
        }
        lock(&self.taken).extend(batch.iter().map(|record| record.lsn));
        Ok(())
    }
}

/// The snapshots a node's replica holds, oldest first.
fn snapshots(disk: &SimDisk) -> Vec<String> {
    let mut names = replica_dir(disk, "snap").list().unwrap_or_default();
    names.retain(|name| name.ends_with(".snap"));
    names.sort();
    names
}

/// Waits until `ready`, for [`PATIENCE`] at most.
fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_replica_keeps_its_log_for_a_sink_that_is_behind_and_releases_it_once_the_sink_has_it() {
    fn small(c: &mut ReplicaConfig) {
        quick(c);
        c.max_batches = 32;
        c.release_step = 4;
    }
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let sinks: Vec<Held> = (0..3).map(|_| Held::default()).collect();
    let net = Net::new(3);
    let nodes: Vec<Option<Runtime<Ledger>>> = (0..3u16)
        .map(|me| {
            let mut cfg = GroupConfig::new(7, me, 3, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = small;
            let sink = sinks[usize::from(me)].clone();
            let node = Runtime::builder(Ledger)
                .partitions(1)
                .configure(often)
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .sink(move |_| Box::new(sink.clone()) as Box<dyn Sink>)
                .group(cfg, net.links(me))
                .start()
                .unwrap();
            Some(node)
        })
        .collect();
    // Snapshots every 8 records: with nothing else reading the log, each
    // standby would let it go up to its older snapshot. While a sink fails,
    // its partition's followers run a round every 100 ms, and a standby that
    // is behind still saves a snapshot at each 8 records it passes.
    for i in 1..=24u64 {
        assert_eq!(deposit(&nodes, "erin", u128::from(i), 1).1, i);
    }
    wait_until("two snapshots on every node", || {
        disks.iter().all(|disk| snapshots(disk).len() >= 2)
    });
    std::thread::sleep(Duration::from_millis(200));
    // No replica let go of what its sink has not taken.
    for (node, disk) in disks.iter().enumerate() {
        assert!(lock(&sinks[node].taken).is_empty());
        assert_eq!(batches(disk).first(), Some(&1), "node {node}");
    }
    for sink in &sinks {
        sink.open.store(true, Ordering::SeqCst);
    }
    for i in 25..=224u64 {
        assert_eq!(deposit(&nodes, "erin", u128::from(i), 1).1, i);
    }
    wait_until("every sink to take every deposit", || {
        sinks.iter().all(|sink| lock(&sink.taken).len() >= 224)
    });
    for node in nodes.into_iter().flatten() {
        wait_until("no follower failing", || node.health().followers.is_empty());
        node.shutdown();
    }
    // Each sink took every record, once and in order, and each replica
    // released its log once its sink had it, never past what it had taken.
    for (node, disk) in disks.iter().enumerate() {
        let taken = lock(&sinks[node].taken).clone();
        assert!(
            taken.iter().zip(1..).all(|(lsn, at)| lsn.0 == at),
            "node {node} took {taken:?}"
        );
        let state = superblock(disk);
        let last = taken.last().map_or(0, |lsn| lsn.0);
        assert!(
            state.base.0 > 0 && state.base.0 <= last,
            "node {node}: {state:?}, took up to {last}"
        );
    }
}

/// Makes node `want` the primary: as long as another leads, that one is
/// cut off until the rest have chosen another, and joined again.
fn lead(nodes: &[Option<Runtime<Ledger>>], net: &Net, want: usize, key: &str) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "node {want} never led");
        let outcome = answered(
            nodes[want]
                .as_ref()
                .unwrap()
                .handle()
                .query(key, Query::Balance),
        );
        let leader = match outcome {
            Outcome::Answer {
                answer: Answer(balance),
                ..
            } => return balance,
            Outcome::Refused(refusal) if refusal.code == RefusalCode::NotLeader => refusal.leader,
            Outcome::Refused(_) => None,
            other => panic!("expected an answer or a refusal, got {other:?}"),
        };
        let Some(leader) = leader.map(usize::from).filter(|&l| l != want) else {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        };
        // Cut off, the leader is replaced once the others notice; joined
        // again, it learns of the new view.
        net.cut(leader, true);
        let moved = Instant::now() + PATIENCE;
        loop {
            assert!(Instant::now() < moved, "no other node led");
            let refused = answered(
                nodes[want]
                    .as_ref()
                    .unwrap()
                    .handle()
                    .query(key, Query::Balance),
            );
            match refused {
                Outcome::Refused(r)
                    if r.code == RefusalCode::NotLeader
                        && r.leader.map(usize::from) == Some(leader) =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Outcome::Refused(r) if r.leader.is_none() => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                _ => break,
            }
        }
        net.cut(leader, false);
    }
}

#[test]
fn a_node_that_lost_its_disk_rejoins_its_group_through_a_snapshot_from_a_peer() {
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    let config = |me: usize| {
        let mut cfg = GroupConfig::new(7, me as u16, 3, GROUP_SEED);
        cfg.new_group = true;
        cfg.tune = quick;
        cfg
    };
    let mut nodes: Vec<Option<Runtime<Ledger>>> = (0..3)
        .map(|me| Some(start(&disks[me], config(me), net.links(me as u16), often).unwrap()))
        .collect();
    let mut total = 0;
    let mut primary = 0;
    for i in 1..=100u64 {
        total += i;
        let (at, now) = deposit(&nodes, "gil", u128::from(i), i);
        assert_eq!(now, total);
        primary = at;
    }

    // A backup goes, and its disk is lost, while the others go on and
    // release the front of their logs.
    let lost = (primary + 1) % 3;
    let other = 3 - primary - lost;
    nodes[lost].take().unwrap().shutdown();
    for i in 101..=200u64 {
        total += i;
        assert_eq!(deposit(&nodes, "gil", u128::from(i), i).1, total);
    }

    // Started again on an empty disk, and not as a new group, it recovers
    // from its peers (D311), which hold the log only from well past its
    // start: it takes a snapshot from one of them. Recovery needs the
    // answers of f + 1 peers, so the others stay up until it follows the
    // primary again, which it shows by the batches it then writes after
    // the snapshot.
    let fresh = disk();
    net.restart(lost);
    let mut cfg = config(lost);
    cfg.new_group = false;
    nodes[lost] = Some(start(&fresh, cfg, net.links(lost as u16), often).unwrap());
    let mut next = 201u64;
    let deadline = Instant::now() + PATIENCE;
    while batches(&fresh).is_empty() {
        assert!(Instant::now() < deadline, "the node never followed again");
        total += next;
        assert_eq!(deposit(&nodes, "gil", u128::from(next), next).1, total);
        next += 1;
        std::thread::sleep(Duration::from_millis(5));
    }

    // With the other backup gone, nothing is committed unless the node that
    // lost its disk takes part.
    nodes[other].take().unwrap().shutdown();
    for _ in 0..20 {
        total += next;
        assert_eq!(deposit(&nodes, "gil", u128::from(next), next).1, total);
        next += 1;
    }

    // The other backup comes back, and the node that lost its disk is made
    // the primary: its engine, built from its standby, which started again
    // from the snapshot, has every deposit.
    net.restart(other);
    let mut cfg = config(other);
    cfg.new_group = false;
    nodes[other] = Some(start(&disks[other], cfg, net.links(other as u16), often).unwrap());
    assert_eq!(lead(&nodes, &net, lost, "gil"), total);
    let (at, now) = deposit(&nodes, "gil", u128::from(next), 1);
    assert_eq!((at, now), (lost, total + 1));
    assert!(nodes[lost].as_ref().unwrap().health().followers.is_empty());
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }

    // Its log starts after the snapshot's base: it never held the first
    // batch, which its peers no longer hold either.
    let state = superblock(&fresh);
    assert!(state.base.0 > 0 && !state.recovering, "{state:?}");
    assert!(!batches(&fresh).contains(&1));
    for &peer in &[primary, other] {
        assert!(!batches(&disks[peer]).contains(&1));
    }
}

#[test]
fn a_replica_that_stopped_with_its_log_nearly_full_lets_it_go_once_started_again() {
    fn small(c: &mut ReplicaConfig) {
        quick(c);
        c.max_batches = 32;
        c.release_step = 4;
    }
    fn every_seven(cfg: &mut RuntimeConfig) {
        cfg.snapshot_every = 7;
    }
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    let start_all = |sinks: &[Held], new_group: bool| -> Vec<Option<Runtime<Ledger>>> {
        (0..3u16)
            .map(|me| {
                let mut cfg = GroupConfig::new(7, me, 3, GROUP_SEED);
                cfg.new_group = new_group;
                cfg.tune = small;
                let sink = sinks[usize::from(me)].clone();
                let node = Runtime::builder(Ledger)
                    .partitions(1)
                    .configure(every_seven)
                    .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                    .sink(move |_| Box::new(sink.clone()) as Box<dyn Sink>)
                    .group(cfg, net.links(me))
                    .start()
                    .unwrap();
                Some(node)
            })
            .collect()
    };
    let snap = |lsn: u64| format!("snap-{lsn:020}.snap");

    // A sink that takes nothing holds every log whole while the group takes
    // 28 deposits, 28 of the 32 batches a log may hold, and every standby
    // saves snapshots at 7, 14, 21 and 28.
    let held: Vec<Held> = (0..3).map(|_| Held::default()).collect();
    let nodes = start_all(&held, true);
    for i in 1..=28u64 {
        assert_eq!(deposit(&nodes, "erin", u128::from(i), 1).1, i);
    }
    wait_until("a snapshot at 28 on every node", || {
        disks.iter().all(|disk| snapshots(disk).contains(&snap(28)))
    });
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
    for disk in &disks {
        assert_eq!(batches(disk).first(), Some(&1));
        assert_eq!(snapshots(disk), [snap(21), snap(28)]);
    }

    // Started again, every standby starts from its snapshot at 28, and its
    // log has room for 4 more batches: too few for the 7 records before its
    // next snapshot. Once its sink has what the log holds, the log goes up
    // to the snapshot at 21, kept from before the stop, and the group goes
    // on.
    for me in 0..3 {
        net.restart(me);
    }
    let sinks: Vec<Held> = (0..3).map(|_| Held::default()).collect();
    for sink in &sinks {
        sink.open.store(true, Ordering::SeqCst);
    }
    let nodes = start_all(&sinks, false);
    // Each deposit waits until every sink has taken the one before. A node
    // that falls further behind than its peers' logs reach back is brought up
    // to them with a snapshot, and its sink, which cannot catch up from a log
    // the snapshot replaced, is left failing (D380): under a heavy load one
    // node can fall that far behind while the other two go on without it.
    for i in 29..=96u64 {
        assert_eq!(deposit(&nodes, "erin", u128::from(i), 1).1, i);
        wait_until("every sink to take the deposit", || {
            sinks.iter().all(|sink| lock(&sink.taken).len() as u64 >= i)
        });
    }
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
    for disk in &disks {
        let state = superblock(disk);
        assert!(state.base.0 > 28, "{state:?}");
    }
}

/// What a replica counted of its hand-offs that does not depend on which
/// of its threads ran first: the rounds it committed as the primary, the
/// messages it handed on and those its links did not take, the messages
/// delivered to it and those dropped, the operations it gave its disk
/// thread and the reports it took back, and the batches it appended.
fn figures(counted: &PartitionStats) -> [u64; 8] {
    let group = counted.group.as_deref().expect("a replica of a group");
    let hand = &group.hand;
    [
        hand.rounds,
        hand.sent,
        hand.unsent,
        hand.delivered,
        hand.undelivered,
        hand.disk_given,
        hand.disk_done,
        group.disk.appends,
    ]
}

/// Waits until a group whose clock stands still is at rest, and returns
/// what each node had counted by then: every report of a disk thread is
/// taken, every partition thread has gone to sleep since the figures were
/// read, and none of them has changed meanwhile. The links here hand a
/// message over before `send` returns, so nothing is on a wire either.
fn at_rest(nodes: &[Option<Runtime<Ledger>>]) -> Vec<PartitionStats> {
    let read = || -> Vec<PartitionStats> {
        let nodes = nodes.iter().flatten();
        nodes
            .map(|node| node.handle().stats_snapshot(0).expect("the partition"))
            .collect()
    };
    let sleeps = |counted: &PartitionStats| counted.group.as_deref().map_or(0, |g| g.hand.sleeps);
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "the group did not come to rest");
        let before = read();
        std::thread::sleep(Duration::from_millis(10));
        let after = read();
        let rested = before.iter().zip(&after).all(|(before, after)| {
            let (was, is) = (figures(before), figures(after));
            was == is && is[5] == is[6] && sleeps(after) > sleeps(before)
        });
        if rested {
            return after;
        }
    }
}

/// Starts a new group of three whose clock stands still, lets it come to
/// rest, has it commit `rounds` rounds one after another, and returns what
/// each replica counted from rest to rest. No replica's tick falls due, so
/// nothing is sent or written but for the rounds; and no replica writes
/// its superblock for a commit point that moved, which each does every
/// sixteenth time otherwise.
fn rounds_counted(rounds: u64) -> Vec<PartitionStats> {
    fn never(c: &mut ReplicaConfig) {
        c.commit_every = u64::MAX;
    }
    let clock = SimClock::new(1_000_000_000);
    let net = Net::new(3);
    let nodes: Vec<Option<Runtime<Ledger>>> = (0..3u16)
        .map(|me| {
            let mut cfg = GroupConfig::new(7, me, 3, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = never;
            let runtime = Runtime::builder(Ledger)
                .partitions(1)
                .configure(|c| {
                    // A thread with nothing to do goes to sleep at once,
                    // and looks again soon.
                    c.spin = 1;
                    c.max_sleep = Duration::from_millis(2);
                })
                .clock(Arc::new(clock.clone()))
                .storage(DirStorage::new(disk().dir("node")))
                .group(cfg, net.links(me))
                .start()
                .unwrap();
            Some(runtime)
        })
        .collect();
    // The group forms and commits its first rounds, which are not counted.
    for i in 1..=4u64 {
        assert_eq!(deposit(&nodes, "erin", u128::from(i), 1).1, i);
    }
    // Wait until the rounds have committed; BatchReader now resolves batches
    // through the store's shared in-memory index, so no directory listings
    // occur on readers.
    let before = at_rest(&nodes);
    for i in 5..5 + rounds {
        assert_eq!(deposit(&nodes, "erin", u128::from(i), 1).1, i);
    }
    let after = at_rest(&nodes);
    // At rest, nothing more is counted.
    for (after, later) in after.iter().zip(&at_rest(&nodes)) {
        assert_eq!(figures(after), figures(later));
    }
    assert_eq!(clock.now(), 0, "the clock never moved");
    // Readers resolve batches through the shared index and never list the
    // log directory.
    for counted in &after {
        let disk = &counted.group.as_deref().expect("a replica of a group").disk;
        assert_eq!(disk.reader_lists, 0, "{disk:?}");
    }
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
    let since = after.iter().zip(&before).map(|(after, before)| {
        let (after, before) = (after.group.as_deref(), before.group.as_deref());
        let group = after.zip(before).map(|(a, b)| Box::new(a.since(b)));
        PartitionStats {
            group,
            ..PartitionStats::default()
        }
    });
    since.collect()
}

#[test]
fn a_committed_round_of_a_group_of_three_counts_the_same_hand_offs_and_wake_ups_on_each_run() {
    const ROUNDS: u64 = 25;
    let mut runs = Vec::new();
    for run in 0..2 {
        let nodes = rounds_counted(ROUNDS);
        let mut sum = PartitionStats::default();
        let mut led = 0;
        for node in &nodes {
            let [
                rounds,
                sent,
                unsent,
                delivered,
                undelivered,
                given,
                done,
                appends,
            ] = figures(node);
            // Each replica appends the batch of a round, and asks nothing
            // else of its disk.
            assert_eq!((given, done, appends), (ROUNDS, ROUNDS, ROUNDS), "{node:?}");
            assert_eq!((unsent, undelivered), (0, 0), "{node:?}");
            if rounds > 0 {
                // The primary hands on the batch for each backup, and each
                // backup's answer is delivered to it.
                assert_eq!((rounds, sent, delivered), (ROUNDS, 2 * ROUNDS, 2 * ROUNDS));
                led += 1;
            } else {
                // A backup is delivered the batch, and hands on its answer.
                assert_eq!((sent, delivered), (ROUNDS, ROUNDS), "{node:?}");
            }
            let counted = node.group.as_deref().expect("a replica of a group");
            // Nothing lists a directory during the rounds: the store only
            // appends, and whatever reads the log reads on from where it
            // was.
            assert_eq!(counted.disk.lists(), 0, "{:?}", counted.disk);
            sum.group.get_or_insert_default().add(counted);
        }
        assert_eq!(led, 1, "one replica led every round");
        // On the three nodes together a round is 4 messages handed on and
        // 4 delivered, 3 operations given to disk threads and 3 reports
        // handed back: 7 wake-ups of partition threads by those who
        // deliver and by disk threads, and 3 of disk threads.
        let all = [
            ROUNDS,
            4 * ROUNDS,
            0,
            4 * ROUNDS,
            0,
            3 * ROUNDS,
            3 * ROUNDS,
            3 * ROUNDS,
        ];
        assert_eq!(figures(&sum), all);
        // How many of the wake-ups found their thread asleep depends on
        // which thread ran first: they are bounded, not the same each run.
        let hand = &sum.group.as_deref().expect("the sum").hand;
        assert!(hand.woken_by_readers <= hand.delivered, "{hand:?}");
        assert!(hand.woken_by_disk <= hand.disk_done, "{hand:?}");
        assert!(hand.disk_woken <= hand.disk_given, "{hand:?}");
        let asleep = hand.woken_by_readers + hand.woken_by_disk;
        assert!(asleep > 0, "no thread was ever found asleep: {hand:?}");
        // Every operation is timed on its way to the disk thread and every
        // report on its way back; a sleep cut short is timed at most once.
        assert_eq!(hand.disk_queue.count(), hand.disk_given);
        assert_eq!(hand.disk_wake.count(), hand.disk_woken);
        assert_eq!(hand.done_wait.count(), hand.disk_done);
        assert!(hand.wake.count() <= asleep, "{hand:?}");
        println!(
            "run {run}: {ROUNDS} rounds; of {} wake-ups by those who deliver {} found the thread \
             asleep, of {} by disk threads {}, of {} of disk threads {} found it waiting; {} \
             sleeps of partition threads, {} of them timed from being found asleep",
            hand.delivered,
            hand.woken_by_readers,
            hand.disk_done,
            hand.woken_by_disk,
            hand.disk_given,
            hand.disk_woken,
            hand.sleeps,
            hand.wake.count(),
        );
        runs.push(figures(&sum));
    }
    assert_eq!(runs[0], runs[1], "the same on each run");
}

// ----- The system records of partition 0 in a group -----

const FOREVER: Timestamp = Timestamp(u64::MAX);

fn entry(n: u8) -> (Vec<u8>, Timestamp) {
    (vec![n; 16], FOREVER)
}

/// Writes a system record to the group as a client that follows refusals
/// would, as [`ask`] does. Returns the node that took it and its position.
fn write_system(
    nodes: &[Option<Runtime<Ledger>>],
    kind: u8,
    entries: Vec<(Vec<u8>, Timestamp)>,
) -> (usize, Lsn) {
    let deadline = Instant::now() + SETTLE;
    let mut at = 0;
    loop {
        assert!(Instant::now() < deadline, "no node took the system record");
        let Some(node) = nodes[at].as_ref() else {
            at = (at + 1) % nodes.len();
            continue;
        };
        let refusal = match node.system().write(kind, entries.clone(), PATIENCE) {
            Ok(lsn) => return (at, lsn),
            Err(refusal) => refusal,
        };
        match refusal.code {
            RefusalCode::NotLeader => match refusal.leader {
                Some(leader)
                    if usize::from(leader) != at && nodes[usize::from(leader)].is_some() =>
                {
                    at = usize::from(leader);
                }
                _ => {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(2));
                }
            },
            RefusalCode::Overloaded | RefusalCode::Stopped | RefusalCode::ShuttingDown => {
                at = (at + 1) % nodes.len();
                std::thread::sleep(Duration::from_millis(2));
            }
            _ => panic!("unexpected refusal {refusal:?}"),
        }
    }
}

/// A node's feed of system records, with what it handed out so far.
struct Fed {
    system: System,
    feed: SystemFeed,
    events: Vec<SystemEvent>,
    fresh: u64,
}

impl Fed {
    fn new(node: &Runtime<Ledger>) -> Fed {
        let system = node.system();
        let feed = system.feed().expect("the feed is free");
        Fed {
            system,
            feed,
            events: Vec::new(),
            fresh: 0,
        }
    }

    fn take(&mut self, wait: Duration) {
        let (fresh, events) = self.feed.next(wait);
        assert!(fresh >= self.fresh, "the freshness went back");
        self.fresh = fresh;
        self.events.extend(events);
    }

    /// Whether the copy is fresh now, as last told.
    fn is_fresh(&self) -> bool {
        self.fresh > self.system.now()
    }

    /// The keys of kind 1 the events leave held, as a server applies them:
    /// a set only adds, and an entry with end zero removes its key.
    fn held(&self) -> BTreeSet<Vec<u8>> {
        let mut held = BTreeSet::new();
        for event in &self.events {
            match event {
                SystemEvent::Set { entries, .. } => {
                    for (kind, key, _) in entries {
                        if *kind == 1 {
                            held.insert(key.clone());
                        }
                    }
                }
                SystemEvent::Applied(applied) if applied.kind == 1 => {
                    for (key, end) in &applied.entries {
                        if *end == Timestamp(0) {
                            held.remove(key);
                        } else {
                            held.insert(key.clone());
                        }
                    }
                }
                _ => {}
            }
        }
        held
    }

    /// Takes what the feed hands out until `done`, for [`SETTLE`] at most:
    /// always once first, so that `done` judges the latest it was told.
    fn until(&mut self, what: &str, mut done: impl FnMut(&Fed) -> bool) {
        let deadline = Instant::now() + SETTLE;
        loop {
            self.take(Duration::from_millis(10));
            if done(self) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}: {:?}, fresh {}",
                self.events,
                self.fresh
            );
        }
    }
}

fn keys(of: &[u8]) -> BTreeSet<Vec<u8>> {
    of.iter().map(|&n| entry(n).0).collect()
}

#[test]
fn every_replica_feeds_what_its_group_committed_and_a_backup_refuses_a_write_naming_the_primary() {
    let (_net, nodes) = group(3, quick, |_| {});
    let (primary, _) = deposit(&nodes, "amy", 1, 1);
    let mut fed: Vec<Fed> = nodes.iter().flatten().map(Fed::new).collect();
    for f in &mut fed {
        f.until("initial set", |f| {
            matches!(f.events.first(), Some(SystemEvent::Set { .. }))
        });
    }
    for b in (0..3).filter(|&b| b != primary) {
        let refused = nodes[b]
            .as_ref()
            .unwrap()
            .system()
            .write(1, vec![entry(1)], PATIENCE)
            .unwrap_err();
        assert_eq!(refused.code, RefusalCode::NotLeader, "{refused}");
        assert_eq!(refused.leader.map(usize::from), Some(primary), "{refused}");
    }
    let (at, lsn) = write_system(&nodes, 1, vec![entry(1), entry(2)]);
    assert_eq!(at, primary);
    for f in &mut fed {
        f.until("the record and a fresh copy", |f| {
            f.held() == keys(&[1, 2]) && f.is_fresh()
        });
        // The whole set came first, then the record itself, in order.
        assert!(
            matches!(f.events[0], SystemEvent::Set { .. }),
            "{:?}",
            f.events
        );
        assert!(
            f.events
                .iter()
                .any(|e| matches!(e, SystemEvent::Applied(a) if a.lsn == lsn)),
            "{:?}",
            f.events
        );
    }
    write_system(&nodes, 1, vec![(entry(1).0, Timestamp(0))]);
    for f in &mut fed {
        f.until("the removal", |f| f.held() == keys(&[2]));
    }
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn a_replica_cut_off_from_its_group_is_not_fresh_once_the_bound_passes_and_is_again_once_back() {
    const WITHIN: Duration = Duration::from_millis(100);
    let net = Net::new(3);
    let nodes: Vec<Option<Runtime<Ledger>>> = (0..3u16)
        .map(|me| {
            let mut cfg = GroupConfig::new(7, me, 3, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = quick;
            cfg.fresh_within = Some(WITHIN);
            Some(start(&disk(), cfg, net.links(me), |_| {}).unwrap())
        })
        .collect();
    let (primary, _) = deposit(&nodes, "bo", 1, 1);
    let mut fed: Vec<Fed> = nodes.iter().flatten().map(Fed::new).collect();
    for f in &mut fed {
        f.until("a fresh copy", Fed::is_fresh);
    }
    let cut = (primary + 1) % 3;
    let other = (primary + 2) % 3;
    net.cut(cut, true);
    let cut_at = fed[cut].system.now();
    // What the others commit meanwhile does not reach it.
    write_system(&nodes, 1, vec![entry(3)]);
    fed[cut].until("the copy to go stale", |f| !f.is_fresh());
    // It was vouched for no longer than the bound after it was cut off,
    // and the time it takes a message in hand to be read.
    let slack = 200_000_000;
    assert!(
        fed[cut].fresh <= cut_at + WITHIN.as_nanos() as u64 + slack,
        "fresh until {} though cut off at {cut_at}",
        fed[cut].fresh
    );
    assert!(!fed[cut].held().contains(&entry(3).0));
    for at in [primary, other] {
        fed[at].until("the record on a replica still in the group", |f| {
            f.held().contains(&entry(3).0) && f.is_fresh()
        });
    }
    net.cut(cut, false);
    fed[cut].until("the record once back, and a fresh copy", |f| {
        f.held().contains(&entry(3).0) && f.is_fresh()
    });
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn every_replica_stays_fresh_while_partition_0_is_written_to_without_a_pause() {
    const WITHIN: Duration = Duration::from_millis(1500);
    let net = Net::new(3);
    let nodes: Vec<Option<Runtime<Ledger>>> = (0..3u16)
        .map(|me| {
            let mut cfg = GroupConfig::new(7, me, 3, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = quick;
            cfg.fresh_within = Some(WITHIN);
            Some(start(&disk(), cfg, net.links(me), |_| {}).unwrap())
        })
        .collect();
    let (primary, _) = deposit(&nodes, "ev", 1, 1);
    let mut fed: Vec<Fed> = nodes.iter().flatten().map(Fed::new).collect();
    for f in &mut fed {
        f.until("a fresh copy", Fed::is_fresh);
    }
    // Many commands in flight at once, so that partition 0's commit point
    // moves on in every turn and the standbys always trail it.
    let stop = Arc::new(AtomicBool::new(false));
    let writer = {
        let stop = stop.clone();
        let handle = nodes[primary].as_ref().unwrap().handle();
        std::thread::spawn(move || {
            let mut written = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let calls: Vec<_> = (0..64)
                    .map(|_| handle.command("ev", Command::Deposit(1)))
                    .collect();
                for call in calls {
                    if matches!(call.wait(), Outcome::Accepted { .. }) {
                        written += 1;
                    }
                }
            }
            written
        })
    };
    let until = Instant::now() + 4 * WITHIN;
    while Instant::now() < until {
        for (at, f) in fed.iter_mut().enumerate() {
            f.take(Duration::from_millis(5));
            assert!(
                f.is_fresh(),
                "node {at}'s copy went stale while partition 0 was written to"
            );
        }
    }
    stop.store(true, Ordering::Relaxed);
    let written = writer.join().unwrap();
    assert!(written > 64, "only {written} commands were taken");
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn after_its_primary_stops_the_new_primary_takes_system_records_and_every_replica_feeds_them() {
    let (_net, mut nodes) = group(3, quick, |_| {});
    let (primary, _) = deposit(&nodes, "cy", 1, 1);
    let mut fed: Vec<Option<Fed>> = nodes.iter().map(|n| n.as_ref().map(Fed::new)).collect();
    write_system(&nodes, 1, vec![entry(1)]);
    fed[primary] = None;
    nodes[primary].take().unwrap().shutdown();
    let (next, _) = write_system(&nodes, 1, vec![entry(2)]);
    assert_ne!(next, primary);
    for f in fed.iter_mut().flatten() {
        f.until("both records on the replicas left, and a fresh copy", |f| {
            f.held() == keys(&[1, 2]) && f.is_fresh()
        });
    }
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn a_replica_that_was_down_is_fresh_only_once_it_holds_what_was_committed_while_it_was() {
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    let config = |me: usize| {
        let mut cfg = GroupConfig::new(7, me as u16, 3, GROUP_SEED);
        cfg.new_group = true;
        cfg.tune = quick;
        cfg
    };
    let mut nodes: Vec<Option<Runtime<Ledger>>> = (0..3)
        .map(|me| Some(start(&disks[me], config(me), net.links(me as u16), |_| {}).unwrap()))
        .collect();
    let (primary, _) = deposit(&nodes, "di", 1, 1);
    write_system(&nodes, 1, vec![entry(1)]);
    let down = (primary + 1) % 3;
    nodes[down].take().unwrap().shutdown();
    for n in 2..=20 {
        write_system(&nodes, 1, vec![entry(n)]);
    }
    net.restart(down);
    let mut cfg = config(down);
    cfg.new_group = false;
    nodes[down] = Some(start(&disks[down], cfg, net.links(down as u16), |_| {}).unwrap());
    let mut f = Fed::new(nodes[down].as_ref().unwrap());
    let all: Vec<u8> = (1..=20).collect();
    f.until("a fresh copy", Fed::is_fresh);
    // Fresh only with everything committed while it was down.
    assert_eq!(f.held(), keys(&all));
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn a_group_whose_standby_takes_no_snapshots_is_never_fresh_and_health_says_why() {
    let (_net, nodes) = group(3, quick, |c| c.snapshot_every = 0);
    deposit(&nodes, "ed", 1, 1);
    write_system(&nodes, 1, vec![entry(1)]);
    let mut fed: Vec<Fed> = nodes.iter().flatten().map(Fed::new).collect();
    let until = Instant::now() + Duration::from_millis(300);
    while Instant::now() < until {
        for f in &mut fed {
            f.take(Duration::from_millis(10));
            assert_eq!(f.fresh, 0);
            assert!(f.events.is_empty(), "{:?}", f.events);
        }
    }
    for node in nodes.iter().flatten() {
        wait_until("the note", || {
            node.health().followers.iter().any(|(p, name, why)| {
                *p == 0 && name == "system records" && why.contains("standby")
            })
        });
    }
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn a_group_whose_copies_would_never_be_fresh_is_refused() {
    let mut cfg = GroupConfig::new(7, 0, 3, GROUP_SEED);
    cfg.new_group = true;
    cfg.fresh_within = Some(Duration::ZERO);
    let net = Net::new(3);
    match start(&disk(), cfg, net.links(0), |_| {}) {
        Err(RuntimeError::Config(why)) => assert!(why.contains("fresh_within"), "{why}"),
        Err(other) => panic!("the wrong error: {other}"),
        Ok(_) => panic!("started"),
    }
}

/// A hello as a node sends it first on each connection to another: a frame
/// of the node, not of a partition, as bit 31 of its length says, of kind
/// 1 and of the first version of that kind, with the CRC-32C of what
/// follows it, then the cluster, the node, the node `to` it is meant for,
/// and the lowest and highest versions of the peer protocol it speaks.
fn hello(cluster: u64, node: u16, to: u16, lowest: u16, highest: u16) -> Vec<u8> {
    let mut rest = Vec::new();
    rest.extend_from_slice(&cluster.to_le_bytes());
    rest.extend_from_slice(&node.to_le_bytes());
    rest.extend_from_slice(&to.to_le_bytes());
    rest.extend_from_slice(&lowest.to_le_bytes());
    rest.extend_from_slice(&highest.to_le_bytes());
    rest.extend_from_slice(&[2, 12]);
    rest.extend_from_slice(&1u32.to_le_bytes());
    rest.extend_from_slice(&GROUP_SEED.fingerprint().to_le_bytes());
    let len = (2 + 4 + rest.len()) as u32;
    let mut out = (len | 1 << 31).to_le_bytes().to_vec();
    out.extend_from_slice(&[1, 1]);
    out.extend_from_slice(&zr_base::crc32c(&rest).to_le_bytes());
    out.extend_from_slice(&rest);
    out
}

/// A message as the links put it on the wire: after its length.
fn frame(message: &[u8]) -> Vec<u8> {
    let mut out = (message.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(message);
    out
}

/// Waits until `what` holds, for at most [`PATIENCE`].
#[track_caller]
fn wait_for(mut what: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !what() {
        assert!(Instant::now() < deadline, "timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// How many messages from peers partition 0 of `node` has taken.
fn delivered(node: &Runtime<Ledger>) -> u64 {
    node.handle()
        .stats_snapshot(0)
        .and_then(|stats| stats.group)
        .map_or(0, |group| group.hand.delivered)
}

#[test]
fn a_message_of_a_tag_this_node_does_not_know_is_dropped_counted_and_recorded_and_the_link_stays_up()
 {
    // Node 0 of a group of three runs alone. The addresses of the others
    // stay bound while it runs, so that nothing else takes them.
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut listeners = listeners.into_iter();
    // The node speaks the first version only, as the peer below does.
    let cfg = LinkConfig {
        cluster_id: 7,
        versions: Versions::new(1, 1).unwrap(),
        ..LinkConfig::default()
    };
    let tcp = Arc::new(TcpLinks::new(0, listeners.next().unwrap(), peers.clone(), cfg).unwrap());
    let _held: Vec<TcpListener> = listeners.collect();
    let mut group = GroupConfig::new(7, 0, 3, GROUP_SEED);
    group.new_group = true;
    group.tune = quick;
    let node = start(&disk(), group, tcp.clone(), |_| {}).unwrap();

    // A peer that says it is node 1, and speaks the first version only.
    let mut conn = TcpStream::connect(peers[0]).unwrap();
    conn.set_read_timeout(Some(PATIENCE)).unwrap();
    conn.write_all(&hello(7, 1, 0, 1, 1)).unwrap();
    // The node answers with its own hello.
    let mut answer = [0u8; 40];
    conn.read_exact(&mut answer).unwrap();
    assert_eq!(answer[..], hello(7, 0, 1, 1, 1)[..]);

    // A message that begins as every message does, with its tag, cluster,
    // partition, sender and view, but of a tag the first version does not
    // have: as a node gets one that a newer node added.
    let mut unknown = vec![0xee];
    unknown.extend_from_slice(&7u64.to_le_bytes());
    unknown.extend_from_slice(&0u32.to_le_bytes());
    unknown.extend_from_slice(&1u16.to_le_bytes());
    unknown.extend_from_slice(&1u64.to_le_bytes());
    unknown.extend_from_slice(b"whatever");
    conn.write_all(&frame(&unknown)).unwrap();
    wait_for(|| node.health().unknown_messages == 1);

    // One it knows, after it on the same connection, is taken.
    let before = delivered(&node);
    let mut known = Vec::new();
    Message::new(7, 0, 1, 1, Body::StartViewChange)
        .encode_at(1, &mut known)
        .unwrap();
    conn.write_all(&frame(&known)).unwrap();
    wait_for(|| delivered(&node) > before);

    let health = node.health();
    assert_eq!(
        (health.unknown_messages, health.unreadable_messages),
        (1, 0)
    );
    // From whom, at which version, and why.
    let dropped: Vec<(Option<u16>, u16, DecodeError)> = health
        .last_dropped
        .iter()
        .map(|d| (d.from, d.version, d.error))
        .collect();
    assert_eq!(dropped, [(Some(1), 1, DecodeError::UnknownTag(0xee))]);
    // The connection is still read, proven by its hello, and nothing was
    // refused.
    let stats = tcp.stats();
    assert_eq!(
        (stats.refused, stats.inbound, stats.inbound_unproven),
        (0, 1, 0),
        "{stats:?}"
    );
    node.shutdown();
}

/// Shuts down every live node in `nodes`.
fn shutdown_group(nodes: Vec<Option<Runtime<Ledger>>>) {
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

/// Waits until `node`'s primary engine reports `durable >= target`, ensuring a
/// majority of the group holds every record through `target` on disk.
fn wait_durable(node: &Runtime<Ledger>, target: Lsn) {
    wait_for(|| {
        node.handle()
            .stats_snapshot(0)
            .is_some_and(|s| s.engine.durable >= target)
    });
}

/// Subscribes after `mark` on the group's current primary, following refusals
/// until a primary answers `Subscribed`.
fn subscribe_after_on_group(
    nodes: &[Option<Runtime<Ledger>>],
    key: &str,
    mark: zr_core::Mark,
    deadline: Instant,
) -> (usize, zero_rs_runtime::Subscription<Ledger>, zr_core::Mark) {
    let mut at = 0;
    loop {
        assert!(Instant::now() < deadline, "no primary accepted subscribe");
        let Some(node) = nodes[at].as_ref() else {
            at = (at + 1) % nodes.len();
            continue;
        };
        let mut sub = node.handle().subscribe_after(key, mark);
        match sub.recv_timeout(PATIENCE).unwrap().unwrap() {
            Outcome::Subscribed { mark: got } => return (at, sub, got),
            Outcome::Refused(r) => match r.code {
                RefusalCode::NotLeader => match r.leader {
                    Some(l) if usize::from(l) != at && nodes[usize::from(l)].is_some() => {
                        at = usize::from(l);
                    }
                    _ => {
                        at = (at + 1) % nodes.len();
                        std::thread::sleep(Duration::from_millis(5));
                    }
                },
                RefusalCode::Overloaded | RefusalCode::Stopped | RefusalCode::ShuttingDown => {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(5));
                }
                _ => panic!("unexpected refusal {r:?}"),
            },
            other => panic!("unexpected subscribe reply {other:?}"),
        }
    }
}

fn relax(cfg: &mut RuntimeConfig) {
    cfg.engine.durability = zero_rs_runtime::Durability::Relaxed;
}

#[test]
fn in_a_group_under_relaxed_a_resume_across_a_clean_change_of_primary_is_exact() {
    let (_net, mut nodes) = group(3, quick, relax);
    let (leader1, _) = deposit(&nodes, "alice", 1, 10);
    let mut sub = nodes[leader1].as_ref().unwrap().handle().subscribe("alice");
    let first_mark = match sub.recv_timeout(PATIENCE).unwrap().unwrap() {
        Outcome::Subscribed { mark } => mark,
        other => panic!("expected Subscribed, got {other:?}"),
    };
    assert_eq!(first_mark.run.unwrap().kind, zr_core::RunKind::ViewRelaxed);

    let _ = deposit(&nodes, "alice", 2, 20);
    match sub.recv_timeout(PATIENCE).unwrap().unwrap() {
        Outcome::Push { place, .. } => assert_eq!(place.lsn(), Lsn(2)),
        other => panic!("expected Push at 2, got {other:?}"),
    }
    let resume_mark = sub.follow().mark().unwrap();
    drop(sub);

    // Wait until a majority has committed LSN 2, then shut down leader1 cleanly.
    wait_durable(nodes[leader1].as_ref().unwrap(), Lsn(2));
    nodes[leader1].take().unwrap().shutdown();

    let deadline = Instant::now() + SETTLE;
    let (leader2, _) = deposit_until(&nodes, "alice", 3, 30, deadline);
    assert_ne!(leader2, leader1);

    let (_, mut sub2, got_mark) = subscribe_after_on_group(&nodes, "alice", resume_mark, deadline);
    assert_eq!(got_mark.place, resume_mark.place);
    assert_ne!(got_mark.run.unwrap().id, resume_mark.run.unwrap().id);
    match sub2.recv_timeout(PATIENCE).unwrap().unwrap() {
        Outcome::Push { place, body, .. } => {
            assert_eq!(place.lsn(), Lsn(3));
            assert_eq!(&body[..], b"deposited 30");
        }
        other => panic!("expected exact resumed Push at 3, got {other:?}"),
    }
    drop(sub2);
    shutdown_group(nodes);
}

#[test]
fn in_a_group_under_relaxed_a_resume_whose_record_a_view_change_cut_off_is_told_a_gap_at_the_last_record_of_its_view()
 {
    let (net, nodes) = group(3, quick, relax);
    let (leader1, _) = deposit(&nodes, "alice", 1, 10);
    let _ = deposit(&nodes, "alice", 2, 20);
    wait_durable(nodes[leader1].as_ref().unwrap(), Lsn(2));

    let mut sub = nodes[leader1].as_ref().unwrap().handle().subscribe("alice");
    let open_mark = match sub.recv_timeout(PATIENCE).unwrap().unwrap() {
        Outcome::Subscribed { mark } => mark,
        other => panic!("expected Subscribed, got {other:?}"),
    };
    let v1_run = open_mark.run.unwrap();
    assert_eq!(v1_run.kind, zr_core::RunKind::ViewRelaxed);

    // Isolate leader1, then issue a relaxed deposit on it: leader1 pushes uncommitted LSN 3
    // locally before stepping down, while backups cannot receive it.
    net.cut(leader1, true);
    let _pending = nodes[leader1].as_ref().unwrap().handle().command_once(
        "alice",
        IdemKey(99),
        Command::Deposit(999),
    );
    let cut_mark = match sub.recv_timeout(PATIENCE).unwrap().unwrap() {
        Outcome::Push { place, .. } if place.lsn() == Lsn(3) => sub.follow().mark().unwrap(),
        Outcome::Ended { .. } => zr_core::Mark::new(
            zr_core::Place::index(
                zr_core::Position {
                    partition: 0,
                    lsn: Lsn(3),
                },
                0,
            ),
            Some(v1_run),
        ),
        other => panic!("unexpected outcome on isolated leader: {other:?}"),
    };
    assert_eq!(cut_mark.run, Some(v1_run));
    drop(sub);

    // Wait for the connected majority to elect a new primary and commit a replacement LSN 3.
    let deadline = Instant::now() + SETTLE;
    let majority: Vec<usize> = (0..3).filter(|&i| i != leader1).collect();
    let leader2 = loop {
        assert!(Instant::now() < deadline, "majority did not elect leader2");
        let mut found = None;
        for &i in &majority {
            let outcome = answered(nodes[i].as_ref().unwrap().handle().command_once(
                "alice",
                IdemKey(3),
                Command::Deposit(30),
            ));
            if matches!(outcome, Outcome::Accepted { .. }) {
                found = Some(i);
                break;
            }
        }
        if let Some(l) = found {
            break l;
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    // Resume on leader2 with the cut-off mark from view V1: told a gap at LSN 2 (last in V1).
    let mut sub2 = nodes[leader2]
        .as_ref()
        .unwrap()
        .handle()
        .subscribe_after("alice", cut_mark);
    match sub2.recv_timeout(PATIENCE).unwrap().unwrap() {
        Outcome::Subscribed { mark } => assert_eq!(mark, cut_mark),
        other => panic!("expected Subscribed echoing asked mark, got {other:?}"),
    }
    match sub2.recv_timeout(PATIENCE).unwrap().unwrap() {
        Outcome::Lagged { position, .. } => assert_eq!(position.lsn, Lsn(2)),
        other => panic!("expected Lagged at last record of V1 (2), got {other:?}"),
    }
    drop(sub2);
    shutdown_group(nodes);
}

#[test]
fn at_last_view_a_relaxed_token_of_last_view_is_judged_by_its_floor_alone() {
    let (_net, mut nodes) = group(3, quick, relax);
    let (leader1, _) = deposit(&nodes, "alice", 1, 10);
    let _ = deposit(&nodes, "alice", 2, 20);
    wait_durable(nodes[leader1].as_ref().unwrap(), Lsn(2));
    nodes[leader1].take().unwrap().shutdown();

    let deadline = Instant::now() + SETTLE;
    let (leader2, _) = deposit_until(&nodes, "alice", 3, 30, deadline);
    let mut probe = nodes[leader2].as_ref().unwrap().handle().subscribe("alice");
    let run = match probe.recv_timeout(PATIENCE).unwrap().unwrap() {
        Outcome::Subscribed { mark } => mark.run.unwrap(),
        other => panic!("expected Subscribed, got {other:?}"),
    };
    drop(probe);
    assert!(run.floor >= Lsn(2));

    let last_view_run = zr_core::Run {
        kind: zr_core::RunKind::ViewRelaxed,
        floor: run.floor,
        id: zr_cluster::LAST_VIEW,
        hash: run.hash,
    };
    let at_floor = zr_core::Mark::new(
        zr_core::Place::whole(zr_core::Position {
            partition: 0,
            lsn: run.floor,
        }),
        Some(last_view_run),
    );
    let (_, mut sub_ok, got_ok) = subscribe_after_on_group(&nodes, "alice", at_floor, deadline);
    assert_eq!(got_ok.place, at_floor.place);
    assert_eq!(got_ok.run, Some(run));
    assert!(matches!(
        sub_ok.recv_timeout(PATIENCE).unwrap().unwrap(),
        Outcome::Push { place, .. } if place.lsn() == Lsn(run.floor.0 + 1)
    ));
    drop(sub_ok);

    let past_floor = zr_core::Mark::new(
        zr_core::Place::whole(zr_core::Position {
            partition: 0,
            lsn: Lsn(run.floor.0 + 1),
        }),
        Some(last_view_run),
    );
    let (_, mut sub_gap, got_gap) = subscribe_after_on_group(&nodes, "alice", past_floor, deadline);
    assert_eq!(got_gap, past_floor);
    assert!(matches!(
        sub_gap.recv_timeout(PATIENCE).unwrap().unwrap(),
        Outcome::Lagged { .. }
    ));
    drop(sub_gap);
    shutdown_group(nodes);
}

#[test]
fn a_single_node_token_at_a_member_is_judged_by_its_floor_alone() {
    let (_net, mut nodes) = group(3, quick, |_| {});
    let (leader1, _) = deposit(&nodes, "alice", 1, 10);
    let _ = deposit(&nodes, "alice", 2, 20);
    wait_durable(nodes[leader1].as_ref().unwrap(), Lsn(2));
    nodes[leader1].take().unwrap().shutdown();

    let deadline = Instant::now() + SETTLE;
    let (leader2, _) = deposit_until(&nodes, "alice", 3, 30, deadline);
    let mut probe = nodes[leader2].as_ref().unwrap().handle().subscribe("alice");
    let run = match probe.recv_timeout(PATIENCE).unwrap().unwrap() {
        Outcome::Subscribed { mark } => mark.run.unwrap(),
        other => panic!("expected Subscribed, got {other:?}"),
    };
    drop(probe);

    for kind in [zr_core::RunKind::Strict, zr_core::RunKind::Relaxed] {
        let single_run = zr_core::Run {
            kind,
            floor: run.floor,
            id: 4242,
            hash: run.hash,
        };
        let at_floor = zr_core::Mark::new(
            zr_core::Place::whole(zr_core::Position {
                partition: 0,
                lsn: run.floor,
            }),
            Some(single_run),
        );
        let (_, mut sub_ok, got_ok) = subscribe_after_on_group(&nodes, "alice", at_floor, deadline);
        assert_eq!(got_ok.place, at_floor.place);
        assert_eq!(got_ok.run, Some(run));
        assert!(matches!(
            sub_ok.recv_timeout(PATIENCE).unwrap().unwrap(),
            Outcome::Push { place, .. } if place.lsn() == Lsn(run.floor.0 + 1)
        ));
        drop(sub_ok);

        let past_floor = zr_core::Mark::new(
            zr_core::Place::whole(zr_core::Position {
                partition: 0,
                lsn: Lsn(run.floor.0 + 1),
            }),
            Some(single_run),
        );
        let (_, mut sub_gap, got_gap) =
            subscribe_after_on_group(&nodes, "alice", past_floor, deadline);
        assert_eq!(got_gap, past_floor);
        assert!(matches!(
            sub_gap.recv_timeout(PATIENCE).unwrap().unwrap(),
            Outcome::Lagged { .. }
        ));
        drop(sub_gap);
    }
    shutdown_group(nodes);
}

#[derive(Default)]
struct GroupSinkLog {
    position: Lsn,
    records: std::collections::BTreeMap<Lsn, Vec<u8>>,
    deliveries: Vec<(usize, Lsn)>,
}

struct GroupOutboxSink {
    node: usize,
    log: Arc<Mutex<GroupSinkLog>>,
}

impl Sink for GroupOutboxSink {
    fn name(&self) -> &str {
        "group-outbox"
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(lock(&self.log).position)
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        let mut s = lock(&self.log);
        for rec in batch {
            let key = rec.key.to_vec();
            if let Some(prev) = s.records.get(&rec.lsn) {
                assert_eq!(prev, &key, "conflicting sink record at {}", rec.lsn);
            } else {
                s.records.insert(rec.lsn, key);
            }
            s.deliveries.push((self.node, rec.lsn));
            if rec.lsn > s.position {
                s.position = rec.lsn;
            }
        }
        Ok(())
    }
}

fn quick_blobs(c: &mut ReplicaConfig) {
    c.heartbeat = 25 * MS;
    c.election_timeout = 800 * MS;
    c.request_timeout = 50 * MS;
}

fn deliver_inbox_group(
    nodes: &[Option<Runtime<zr_testkit::inbox::Inbox>>],
    mailbox: &str,
    idem: u128,
    blob: zr_core::BlobRef,
    deadline: Instant,
) -> (usize, Lsn) {
    let mut at = 0;
    loop {
        assert!(Instant::now() < deadline, "no primary accepted delivery");
        let Some(node) = nodes[at].as_ref() else {
            at = (at + 1) % nodes.len();
            continue;
        };
        let outcome = node
            .handle()
            .command_once(
                mailbox,
                IdemKey(idem),
                zr_testkit::inbox::Command::Deliver(blob),
            )
            .wait_timeout(PATIENCE)
            .unwrap_or_else(|_| panic!("command timed out"));
        match outcome {
            Outcome::Accepted { position, .. } => return (at, position.lsn),
            Outcome::Refused(r) => match r.code {
                RefusalCode::NotLeader => match r.leader {
                    Some(l) if usize::from(l) != at && nodes[usize::from(l)].is_some() => {
                        at = usize::from(l);
                    }
                    _ => {
                        at = (at + 1) % nodes.len();
                        std::thread::sleep(Duration::from_millis(5));
                    }
                },
                RefusalCode::Overloaded | RefusalCode::Stopped | RefusalCode::ShuttingDown => {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(5));
                }
                _ => panic!("unexpected inbox refusal: {r:?}"),
            },
            other => panic!("unexpected inbox outcome: {other:?}"),
        }
    }
}

#[test]
fn a_group_of_three_over_file_blob_store_replicates_uploads_loads_across_nodes_and_fails_over_leader_only_sink()
 {
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let sink_log = Arc::new(Mutex::new(GroupSinkLog::default()));
    let mut nodes: Vec<Option<Runtime<zr_testkit::inbox::Inbox>>> = (0..3u16)
        .map(|me| {
            let store = zr_blob::FileBlobStore::open(
                disks[usize::from(me)].dir("blobs"),
                zr_blob::BlobConfig::default(),
            )
            .unwrap();
            let mut gcfg = GroupConfig::new(29, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = quick_blobs;
            gcfg.blob_copy_timeout = Duration::from_millis(250);
            let log_ref = sink_log.clone();
            let rt = Runtime::builder(zr_testkit::inbox::Inbox)
                .partitions(1)
                .configure(|c| {
                    c.blob_ttl = Duration::from_secs(30);
                    c.sweep_every = Duration::from_secs(5);
                })
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .blobs(store)
                .group(gcfg, net.links(me))
                .sink(move |_| {
                    Box::new(GroupOutboxSink {
                        node: usize::from(me),
                        log: log_ref.clone(),
                    })
                })
                .sink_mode("group-outbox", zero_rs_runtime::SinkMode::LeaderOnly)
                .sink_cap("group-outbox", 16 << 20)
                .start()
                .unwrap();
            Some(rt)
        })
        .collect();

    for node in nodes.iter().flatten() {
        let h = node.health();
        assert!(h.blobs_whole);
        assert_eq!(h.blobs_wanted, 0);
    }

    // Wait until the group has elected a primary and its blob copier has
    // learned its `Role::Primary` state before cutting a backup.
    let deadline = Instant::now() + SETTLE;
    let body1 = Bytes::from(vec![0x5Au8; 18_000]);
    let mut primary = None;
    let mut blob1 = None;
    while primary.is_none() {
        assert!(Instant::now() < deadline, "no primary accepted blob1");
        for (i, slot) in nodes.iter().enumerate() {
            let Some(rt) = slot.as_ref() else {
                continue;
            };
            if rt
                .members(0)
                .ok()
                .and_then(|m| m.active().map(|a| a.consensus_role))
                != Some(zr_cluster::Role::Primary)
            {
                continue;
            }
            let backup = (i + 1) % 3;
            net.cut(backup, true);
            match rt
                .handle()
                .store_blob(body1.clone())
                .wait_timeout(PATIENCE)
                .unwrap_or_else(|_| panic!("store_blob timed out"))
            {
                Ok(b) => {
                    primary = Some(i);
                    blob1 = Some(b);
                    break;
                }
                Err(r) if r.code == RefusalCode::NotLeader => {
                    net.cut(backup, false);
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(r) => panic!("unexpected store_blob refusal on primary {i}: {r:?}"),
            }
        }
        if primary.is_none() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let primary = primary.unwrap();
    let backup = (primary + 1) % 3;
    let other = (primary + 2) % 3;
    let blob1 = blob1.unwrap();

    // Isolated backup does not hold blob1 locally yet.
    let rep1 = zr_blob::verify_blobs(disks[backup].dir("blobs").as_ref(), false).unwrap();
    assert!(rep1.is_clean());
    assert_eq!((rep1.blobs_checked, rep1.staged_checked), (0, 0));

    // Uploading on isolated backup is refused immediately with NotLeader.
    let backup_err = nodes[backup]
        .as_ref()
        .unwrap()
        .handle()
        .store_blob(Bytes::from_static(b"backup-upload"))
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("backup store_blob timed out"))
        .expect_err("backup upload must not succeed");
    assert_eq!(backup_err.code, RefusalCode::NotLeader);

    // Isolating the primary (1 of 3 reachable) refuses uploads with Overloaded on timeout.
    net.cut(other, true);
    let iso_err = nodes[primary]
        .as_ref()
        .unwrap()
        .handle()
        .store_blob(Bytes::from_static(b"isolated-upload"))
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("isolated store_blob timed out"))
        .expect_err("isolated primary upload must not succeed");
    assert_eq!(iso_err.code, RefusalCode::Overloaded);

    // Reconnect both peers and load blob1 from the backup over peer links.
    net.cut(other, false);
    net.cut(backup, false);
    let loaded = nodes[backup]
        .as_ref()
        .unwrap()
        .handle()
        .load_blob(blob1)
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("load_blob timed out"))
        .expect("cross-node fetch succeeds");
    assert_eq!(loaded, body1);

    // Loading a non-existent blob returns NotFound once whole quorum agrees.
    let ghost = zr_core::BlobRef {
        hash: [0xCD; 32],
        len: 55,
    };
    let miss_err = nodes[backup]
        .as_ref()
        .unwrap()
        .handle()
        .load_blob(ghost)
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("ghost load_blob timed out"))
        .expect_err("ghost blob must not be found");
    assert_eq!(miss_err.code, RefusalCode::NotFound);

    // Deliver two facts and confirm LeaderOnly sink delivers from primary only.
    let deadline = Instant::now() + SETTLE;
    let store_on_primary = |nodes: &[Option<Runtime<zr_testkit::inbox::Inbox>>],
                            body: Bytes,
                            deadline: Instant|
     -> zr_core::BlobRef {
        while Instant::now() < deadline {
            for node in nodes.iter().flatten() {
                match node
                    .handle()
                    .store_blob(body.clone())
                    .wait_timeout(PATIENCE)
                {
                    Ok(Ok(blob)) => return blob,
                    Ok(Err(r))
                        if matches!(r.code, RefusalCode::NotLeader | RefusalCode::Overloaded) => {}
                    Ok(Err(r)) => panic!("unexpected store_blob refusal: {r:?}"),
                    Err(_) => {}
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out uploading blob on primary");
    };
    let body2 = Bytes::from_static(b"second-replicated-body");
    let blob2 = store_on_primary(&nodes, body2, deadline);
    let (leader1, lsn1) = deliver_inbox_group(&nodes, "alice", 1, blob1, deadline);
    let (leader1_b, lsn2) = deliver_inbox_group(&nodes, "alice", 2, blob2, deadline);
    wait_for(|| lock(&sink_log).position >= lsn2);
    std::thread::sleep(Duration::from_millis(80));
    let before_len = {
        let s = lock(&sink_log);
        let expected_senders = BTreeSet::from([leader1, leader1_b]);
        let senders: BTreeSet<usize> = s.deliveries.iter().map(|&(n, _)| n).collect();
        assert!(
            senders.is_subset(&expected_senders),
            "non-primary delivered before failover: senders={senders:?}, expected={expected_senders:?}"
        );
        assert!(lsn2 > lsn1);
        s.deliveries.len()
    };

    // Shut down the current primary and confirm the next primary takes over.
    nodes[leader1_b].take().unwrap().shutdown();
    let body3 = Bytes::from_static(b"after-failover-body");
    let blob3 = store_on_primary(&nodes, body3.clone(), deadline);
    let (leader2, lsn3) = deliver_inbox_group(&nodes, "bob", 3, blob3, deadline);
    assert_ne!(leader2, leader1_b);
    wait_for(|| lock(&sink_log).position >= lsn3);
    {
        let s = lock(&sink_log);
        let after_senders: BTreeSet<usize> =
            s.deliveries[before_len..].iter().map(|&(n, _)| n).collect();
        assert_eq!(
            after_senders,
            BTreeSet::from([leader2]),
            "only new primary {leader2} may deliver after failover: {:?}",
            &s.deliveries[before_len..]
        );
        for lsn in 1..=lsn3.0 {
            assert!(
                s.records.contains_key(&Lsn(lsn)),
                "shared sink missing record {lsn}"
            );
        }
    }

    for node in nodes.iter().flatten() {
        wait_for(|| node.health().blobs_wanted == 0);
        assert!(node.health().blobs_whole);
        let got = node
            .handle()
            .load_blob(blob3)
            .wait_timeout(PATIENCE)
            .unwrap_or_else(|_| panic!("post-failover load timed out"))
            .expect("blob3 readable");
        assert_eq!(got, body3);
    }
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
    for (i, d) in disks.iter().enumerate() {
        let rep = zr_blob::verify_blobs(d.dir("blobs").as_ref(), false).unwrap();
        assert!(rep.is_clean(), "disk {i} findings: {:?}", rep.findings);
    }
}

#[test]
fn an_idle_group_sweeps_an_unnamed_staged_blob_on_every_replica() {
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let nodes: Vec<Runtime<zr_testkit::inbox::Inbox>> = (0..3u16)
        .map(|me| {
            let store = zr_blob::FileBlobStore::open(
                disks[usize::from(me)].dir("blobs"),
                zr_blob::BlobConfig::default(),
            )
            .unwrap();
            let mut gcfg = GroupConfig::new(31, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = quick;
            gcfg.blob_copy_timeout = Duration::from_secs(2);
            Runtime::builder(zr_testkit::inbox::Inbox)
                .partitions(1)
                .configure(|c| {
                    c.blob_ttl = Duration::from_millis(200);
                    c.sweep_every = Duration::from_millis(60);
                })
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .blobs(store)
                .group(gcfg, net.links(me))
                .start()
                .unwrap()
        })
        .collect();

    let deadline = Instant::now() + SETTLE;
    let blob = loop {
        assert!(Instant::now() < deadline, "no primary accepted staged blob");
        let mut stored = None;
        for rt in &nodes {
            match rt
                .handle()
                .store_blob(Bytes::from_static(b"ephemeral-staged-body"))
                .wait_timeout(PATIENCE)
                .unwrap_or_else(|_| panic!("store_blob timed out"))
            {
                Ok(b) => {
                    stored = Some(b);
                    break;
                }
                Err(r) if r.code == RefusalCode::NotLeader => {}
                Err(r) => panic!("unexpected store_blob refusal: {r:?}"),
            }
        }
        if let Some(b) = stored {
            break b;
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    // Issue no commands: automatic idle stamping advances the commit horizon
    // so every replica sweeps the staged body.
    wait_for(|| {
        disks.iter().all(|d| {
            zr_blob::verify_blobs(d.dir("blobs").as_ref(), false)
                .is_ok_and(|r| r.is_clean() && r.staged_checked == 0 && r.blobs_checked == 0)
        })
    });

    let err = nodes[0]
        .handle()
        .load_blob(blob)
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("load_blob timed out"))
        .expect_err("swept blob must report NotFound");
    assert_eq!(err.code, RefusalCode::NotFound);

    for node in nodes {
        node.shutdown();
    }
}

/// Captures outbound peer frames and lets a test inject inbound frames
/// directly into the runtime's [`Inbound`] handler.
struct CapturingLinks {
    inbound: Mutex<Option<Arc<dyn Inbound>>>,
    sent: Mutex<Vec<(u16, u16, Bytes)>>,
}

impl CapturingLinks {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inbound: Mutex::new(None),
            sent: Mutex::new(Vec::new()),
        })
    }

    fn deliver(&self, message: &Message) {
        let version = Versions::RELEASED.highest();
        let mut bytes = Vec::new();
        message.encode_at(version, &mut bytes).unwrap();
        let inbound = lock(&self.inbound)
            .clone()
            .expect("links started before delivering");
        inbound.deliver(version, Bytes::from(bytes));
    }

    fn take_sent(&self) -> Vec<(u16, Message)> {
        let raw = std::mem::take(&mut *lock(&self.sent));
        raw.into_iter()
            .map(|(to, version, bytes)| (to, Message::decode_at(version, &bytes).unwrap()))
            .collect()
    }
}

impl PeerLinks for CapturingLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        *lock(&self.inbound) = Some(inbound);
        Ok(())
    }

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        lock(&self.sent).push((to, version, message));
        true
    }

    fn stop(&self) {
        *lock(&self.inbound) = None;
    }
}

/// Builds a valid retired [`zr_cluster::GroupArea`] for `node` at `epoch`
/// listing `survivor` as the sole member of the new epoch.
fn retired_area(node: u16, stint: u64, epoch: u32, survivor: u16) -> zr_cluster::GroupArea {
    assert_ne!(node, survivor);
    assert!(epoch > 0);
    let members = zr_cluster::Members::from_vec(vec![zr_cluster::Member::formation(survivor)])
        .expect("single survivor member list");
    let record = zr_cluster::GroupRecord {
        epoch,
        q: u64::from(epoch),
        hash: 0x51a7_u64.wrapping_add(u64::from(epoch)),
        first_view: u64::from(epoch) * 2,
        members,
    };
    let area = zr_cluster::GroupArea {
        role: zr_cluster::MemberRole::Retired,
        mark: zr_cluster::AreaMark::None,
        node,
        stint,
        record,
    };
    area.check().expect("retired area validates");
    area
}

fn key_for_partition(partitions: u32, seed: RoutingSeed, target: PartitionId) -> String {
    let placement = Partitioner::new(partitions, seed);
    for i in 0..10_000u32 {
        let candidate = format!("k-{i}");
        if placement.partition_of(candidate.as_bytes()) == target {
            return candidate;
        }
    }
    panic!("could not find a key routing to partition {target}");
}

fn assert_not_leader_no_hint(outcome: Outcome<Ledger>) {
    match outcome {
        Outcome::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::NotLeader, "{refusal:?}");
            assert_eq!(refusal.leader, None, "{refusal:?}");
        }
        other => panic!("expected NotLeader with no leader, got {other:?}"),
    }
}

fn proc_status_value(field: &str) -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

fn assert_replica_dirs_empty(d: &SimDisk, partition: PartitionId) {
    use zero_rs_runtime::Storage as _;
    let mut storage = DirStorage::new(d.dir("node"));
    let dirs = storage.replica(partition).unwrap();
    assert!(dirs.log.list().unwrap().is_empty(), "log dir not empty");
    assert!(dirs.meta.list().unwrap().is_empty(), "meta dir not empty");
    if let Some(snap) = dirs.snapshots {
        assert!(snap.list().unwrap().is_empty(), "snap dir not empty");
    }
}

#[test]
fn live_solo_join_after_empty_start_unparks_idle_follower_thread() {
    let d = disk();
    let net = Net::new(1);
    let mut cfg = GroupConfig::new(7, 0, 1, GROUP_SEED).with_initial_partitions([]);
    cfg.new_group = true;
    cfg.tune = quick;
    let mut node = start(&d, cfg, net.links(0), |c| {
        c.snapshot_every = 4;
        c.follower_idle = Duration::from_millis(5);
    })
    .unwrap();
    assert!(!node.replica_running(0));
    assert!(!node.replica_retired(0));
    assert!(node.health().stopped.is_empty());
    assert!(answered(node.handle().stats(0)).is_ok());
    assert!(
        node.handle()
            .stats_snapshot(0)
            .unwrap()
            .followers
            .is_empty()
    );

    // Never-started slot keeps its queue closed and `closed` returns NotLeader with no leader.
    assert_not_leader_no_hint(answered(node.handle().command("a", Command::Deposit(1))));
    assert_not_leader_no_hint(answered(node.handle().query("a", Query::Balance)));

    // Edge port hitting the closed queue also receives NotLeader with no leader.
    let mut port = node.edge(|| {}).unwrap();
    let edge_err = port
        .command(
            1,
            1,
            zero_rs_runtime::Origin::key("a"),
            None,
            Command::Deposit(1),
        )
        .unwrap_err();
    assert_eq!(edge_err.code, RefusalCode::NotLeader);
    assert_eq!(edge_err.leader, None);

    // Join partition 0 live after startup; unparks the follower thread that was parked idle.
    node.start_replica(0, true).unwrap();
    assert!(node.replica_running(0));
    assert!(
        !node
            .handle()
            .stats_snapshot(0)
            .unwrap()
            .followers
            .is_empty()
    );

    let nodes = [Some(node)];
    assert_eq!(deposit(&nodes, "a", 1, 7).1, 7);
    assert_eq!(balance(&nodes, "a").1, 7);

    // The same edge port works once the queue is reopened.
    port.command(
        1,
        2,
        zero_rs_runtime::Origin::key("a"),
        Some(IdemKey(2)),
        Command::Deposit(3),
    )
    .unwrap();
    port.flush();
    let mut got = None;
    wait_for(|| {
        if let Some(zero_rs_runtime::EdgeEvent::Outcome { outcome, .. }) = port.poll() {
            got = Some(outcome);
            true
        } else {
            false
        }
    });
    assert!(
        matches!(
            got,
            Some(Outcome::Accepted {
                reply: Balance(10),
                ..
            })
        ),
        "{got:?}"
    );
    drop(port);
    for n in nodes {
        n.unwrap().shutdown();
    }
}

#[test]
fn live_join_after_start_opens_closed_slot_and_joins_quorum() {
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let k0 = key_for_partition(2, GROUP_SEED, 0);
    let k1 = key_for_partition(2, GROUP_SEED, 1);

    let mut nodes: Vec<Option<Runtime<Ledger>>> = (0..3u16)
        .map(|me| {
            let mut cfg = GroupConfig::new(17, me, 3, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = quick;
            if me == 2 {
                cfg = cfg.with_initial_partitions([0]);
            }
            Some(
                Runtime::builder(Ledger)
                    .partitions(2)
                    .configure(|c| {
                        c.follower_threads = 2;
                        c.follower_idle = Duration::from_millis(5);
                    })
                    .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                    .group(cfg, net.links(me))
                    .start()
                    .unwrap(),
            )
        })
        .collect();

    // Node 2 holds partition 0, not partition 1. Unheld partition 1 returns
    // NotLeader (optionally carrying a gossip redirect to another member, never
    // self-redirecting to node 2).
    let node2 = nodes[2].as_ref().unwrap();
    assert!(node2.replica_running(0));
    assert!(!node2.replica_running(1));
    for outcome in [
        answered(node2.handle().command(k1.as_str(), Command::Deposit(1))),
        answered(node2.handle().query(k1.as_str(), Query::Balance)),
    ] {
        match outcome {
            Outcome::Refused(refusal) => {
                assert_eq!(refusal.code, RefusalCode::NotLeader, "{refusal:?}");
                assert_ne!(refusal.leader, Some(2), "{refusal:?}");
            }
            other => panic!("expected NotLeader on unheld partition 1, got {other:?}"),
        }
    }

    // Commit on both partitions (partition 1 reaches quorum via nodes 0 and 1).
    assert_eq!(deposit(&nodes, &k0, 1, 5).1, 5);
    assert_eq!(deposit(&nodes, &k1, 2, 10).1, 10);
    assert_eq!(deposit(&nodes, &k1, 3, 15).1, 25);

    // Join partition 1 on node 2 while the node is running (unformatted: recovers from peers).
    nodes[2].as_mut().unwrap().start_replica(1, false).unwrap();
    assert!(nodes[2].as_ref().unwrap().replica_running(1));

    // Wait until node 2 completes recovery and reports the live primary as a
    // backup (recovery needs answers from both remaining peers in a group of 3).
    wait_for(|| {
        matches!(
            answered(
                nodes[2]
                    .as_ref()
                    .unwrap()
                    .handle()
                    .query(k1.as_str(), Query::Balance)
            ),
            Outcome::Refused(r) if r.code == RefusalCode::NotLeader && r.leader.is_some()
        )
    });

    // Shut down node 0 so partition 1 now requires node 2 in its quorum of 2/3.
    nodes[0].take().unwrap().shutdown();
    assert_eq!(
        deposit_until(&nodes, &k1, 4, 5, Instant::now() + SETTLE).1,
        30
    );
    assert_eq!(balance_until(&nodes, &k1, Instant::now() + SETTLE).1, 30);

    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn retire_forget_and_join_again_in_one_process() {
    let d = disk();
    let links = CapturingLinks::new();
    let mut cfg = GroupConfig::new(21, 0, 1, GROUP_SEED);
    cfg.new_group = true;
    cfg.tune = quick;
    let mut node = start(&d, cfg, links.clone(), |c| {
        c.snapshot_every = 4;
        c.follower_idle = Duration::from_millis(5);
    })
    .unwrap();

    // Commit initial state before retirement.
    let mut nodes = vec![Some(node)];
    assert_eq!(deposit(&nodes, "acct", 1, 12).1, 12);
    node = nodes.pop().unwrap().unwrap();
    assert!(
        !node
            .handle()
            .stats_snapshot(0)
            .unwrap()
            .followers
            .is_empty()
    );

    // Forgetting a running slot is refused.
    assert!(matches!(
        node.forget_replica(0),
        Err(RuntimeError::Config(_))
    ));

    // Retire partition 0 and keep its epoch-2 record for stateless notices.
    let area = retired_area(0, 9, 2, 1);
    assert!(node.retire_replica(0, area).unwrap());
    assert!(!node.replica_running(0));
    assert!(node.replica_retired(0));
    assert!(node.health().stopped.is_empty());
    assert!(answered(node.handle().stats(0)).is_ok());
    assert!(
        node.handle()
            .stats_snapshot(0)
            .unwrap()
            .followers
            .is_empty()
    );
    assert!(node.health().follower_lag.is_empty());

    // Rejoining a live-retired slot before forgetting it is refused.
    assert!(matches!(
        node.start_replica(0, false),
        Err(RuntimeError::Config(_))
    ));
    assert!(matches!(
        node.start_replica(0, true),
        Err(RuntimeError::Config(_))
    ));

    // Empty-slot second loop refuses client requests with NotLeader and no leader.
    assert_not_leader_no_hint(answered(node.handle().command("acct", Command::Deposit(1))));
    assert_not_leader_no_hint(answered(node.handle().query("acct", Query::Balance)));

    // Lower-epoch peer message gets an Epoch notice back; equal-epoch gets none.
    let _ = links.take_sent();
    links.deliver(&Message::in_epoch(21, 0, 1, 0, 0, 0, Body::StartViewChange));
    let mut notices = Vec::new();
    wait_for(|| {
        notices.extend(links.take_sent());
        !notices.is_empty()
    });
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].0, 1);
    assert_eq!(notices[0].1.epoch, 2);
    assert!(matches!(notices[0].1.body, Body::Epoch { .. }));

    links.deliver(&Message::in_epoch(21, 0, 1, 2, 0, 4, Body::StartViewChange));
    // Round-trip a client request so we know the empty-slot loop processed the peer inbox.
    assert_not_leader_no_hint(answered(node.handle().query("acct", Query::Balance)));
    assert!(links.take_sent().is_empty());

    // Forget removes the retired record and clears all partition directories.
    node.forget_replica(0).unwrap();
    assert!(!node.replica_retired(0));
    assert_replica_dirs_empty(&d, 0);
    // Safe to call twice.
    node.forget_replica(0).unwrap();

    // Lower-epoch message is now dropped silently.
    links.deliver(&Message::in_epoch(21, 0, 1, 0, 0, 0, Body::StartViewChange));
    assert_not_leader_no_hint(answered(node.handle().query("acct", Query::Balance)));
    assert!(links.take_sent().is_empty());

    // Rejoin in the same process and same slot with a freshly formatted store.
    node.start_replica(0, true).unwrap();
    assert!(node.replica_running(0));
    assert!(!node.replica_retired(0));
    assert!(
        !node
            .handle()
            .stats_snapshot(0)
            .unwrap()
            .followers
            .is_empty()
    );
    assert!(!node.health().follower_lag.is_empty());
    let nodes = [Some(node)];
    assert_eq!(deposit(&nodes, "acct", 2, 3).1, 3);
    assert_eq!(balance(&nodes, "acct").1, 3);
    for n in nodes {
        n.unwrap().shutdown();
    }
}

#[test]
fn boot_with_retired_superblock_starts_no_replica_and_answers_lower_epoch_notices() {
    use zero_rs_runtime::Storage as _;

    let d = disk();
    let area = retired_area(0, 5, 3, 1);
    {
        let mut storage = DirStorage::new(d.dir("node"));
        let dirs = storage.replica(0).unwrap();
        let initial = zr_wal::SuperblockState {
            cluster_id: 29,
            partition: 0,
            ..zr_wal::SuperblockState::default()
        };
        let mut sb =
            zr_wal::Superblock::format(dirs.meta.clone(), &initial, zr_wal::StoreKind::BatchFiles)
                .unwrap();
        let retired_state = zr_wal::SuperblockState {
            cluster_id: 29,
            partition: 0,
            view: area.record.first_view,
            voted_view: area.record.first_view,
            commit_lsn: Lsn(area.record.q),
            ..zr_wal::SuperblockState::default()
        };
        let encoded = area.to_arc();
        sb.begin_write(&retired_state, Some(&encoded)).unwrap();
        while sb.write_step().unwrap().is_none() {}
    }

    let links = CapturingLinks::new();
    let mut cfg = GroupConfig::new(29, 0, 1, GROUP_SEED);
    cfg.new_group = false;
    cfg.tune = quick;
    let mut node = start(&d, cfg, links.clone(), |_| {}).unwrap();
    assert!(!node.replica_running(0));
    assert!(node.replica_retired(0));
    assert!(node.health().stopped.is_empty());

    // Closed queue answers NotLeader with no leader.
    assert_not_leader_no_hint(answered(node.handle().command("x", Command::Deposit(1))));

    // Lower-epoch peer message answered statelessly by GroupInbound with zero partition threads.
    links.deliver(&Message::in_epoch(29, 0, 1, 1, 0, 0, Body::StartViewChange));
    let sent = links.take_sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, 1);
    assert_eq!(sent[0].1.epoch, 3);
    assert!(matches!(sent[0].1.body, Body::Epoch { .. }));

    // Rejoining before forgetting a retired superblock on disk is refused.
    assert!(answered(node.handle().stats(0)).is_ok());
    assert!(matches!(
        node.start_replica(0, false),
        Err(RuntimeError::Config(_))
    ));
    assert!(matches!(
        node.start_replica(0, true),
        Err(RuntimeError::Config(_))
    ));

    // Forget removes the retired superblock and lets the slot join live.
    node.forget_replica(0).unwrap();
    assert!(!node.replica_retired(0));
    assert_replica_dirs_empty(&d, 0);
    node.start_replica(0, true).unwrap();
    assert!(node.replica_running(0));

    let nodes = [Some(node)];
    assert_eq!(deposit(&nodes, "x", 1, 9).1, 9);
    for n in nodes {
        n.unwrap().shutdown();
    }
}

#[test]
fn stop_while_batch_is_in_flight_gives_engine_clients_not_leader() {
    fn long_read(c: &mut ReplicaConfig) {
        quick(c);
        c.request_timeout = 5_000 * MS;
    }
    let (net, mut nodes) = group(3, long_read, |_| {});
    let (leader, bal) = deposit(&nodes, "k", 1, 10);
    assert_eq!(bal, 10);

    // Cut both backups so the primary appends a batch that cannot reach quorum.
    for idx in 0..3 {
        if idx != leader {
            net.cut(idx, true);
        }
    }

    let handle = nodes[leader].as_ref().unwrap().handle();
    let cmd_calls: Vec<_> = (0..4u128)
        .map(|i| handle.command_once("k", IdemKey(100 + i), Command::Deposit(1)))
        .collect();
    let query_call = handle.query("k", Query::Balance);

    // Wait until the engine has taken the commands into an uncommitted in-flight batch.
    wait_for(|| {
        handle
            .stats_snapshot(0)
            .is_some_and(|s| s.queued == 0 && s.engine.waiting >= 4)
    });

    // Stop the primary's replica while the batch and quorum read barrier are in flight.
    assert!(nodes[leader].as_mut().unwrap().stop_replica(0).unwrap());
    assert!(!nodes[leader].as_ref().unwrap().replica_running(0));
    assert!(nodes[leader].as_ref().unwrap().health().stopped.is_empty());

    for call in cmd_calls {
        assert_not_leader_no_hint(answered(call));
    }
    assert_not_leader_no_hint(answered(query_call));

    // Subsequent requests hit the empty-slot second loop and also get NotLeader with no leader.
    assert_not_leader_no_hint(answered(handle.command("k", Command::Deposit(1))));

    // Stopping an already-empty slot is idempotent and returns false.
    assert!(!nodes[leader].as_mut().unwrap().stop_replica(0).unwrap());

    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn start_request_for_running_slot_is_refused() {
    let d = disk();
    let net = Net::new(1);
    let mut cfg = GroupConfig::new(33, 0, 1, GROUP_SEED);
    cfg.new_group = true;
    cfg.tune = quick;
    let mut node = start(&d, cfg, net.links(0), |_| {}).unwrap();
    let mut nodes = vec![Some(node)];
    assert_eq!(deposit(&nodes, "k", 1, 5).1, 5);
    node = nodes.pop().unwrap().unwrap();

    assert!(matches!(
        node.start_replica(0, false),
        Err(RuntimeError::Config(_))
    ));
    assert!(matches!(
        node.start_replica(0, true),
        Err(RuntimeError::Config(_))
    ));
    assert!(node.replica_running(0));
    assert!(node.health().stopped.is_empty());

    // The running replica stays healthy and keeps serving commands.
    let nodes = [Some(node)];
    assert_eq!(deposit(&nodes, "k", 2, 6).1, 11);
    for n in nodes {
        n.unwrap().shutdown();
    }
}

#[test]
fn hundred_joins_and_retirements_keep_threads_and_memory_flat() {
    let d = disk();
    let net = Net::new(1);
    let mut cfg = GroupConfig::new(41, 0, 1, GROUP_SEED).with_initial_partitions([]);
    cfg.new_group = true;
    cfg.tune = quick;
    let mut node = start(&d, cfg, net.links(0), |c| {
        c.snapshot_every = 4;
        c.follower_idle = Duration::from_millis(5);
    })
    .unwrap();
    let area = retired_area(0, 1, 1, 1);

    let run_cycle = |node: &mut Runtime<Ledger>, cycle: u128| {
        node.start_replica(0, true).unwrap();
        let handle = node.handle();
        let deadline = Instant::now() + PATIENCE;
        loop {
            assert!(
                Instant::now() < deadline,
                "cycle {cycle}: deposit timed out"
            );
            match answered(handle.command_once("k", IdemKey(cycle + 1), Command::Deposit(1))) {
                Outcome::Accepted {
                    reply: Balance(1), ..
                } => break,
                Outcome::Refused(r)
                    if matches!(r.code, RefusalCode::Overloaded | RefusalCode::NotLeader) =>
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                other => panic!("cycle {cycle}: unexpected outcome {other:?}"),
            }
        }
        assert!(node.retire_replica(0, area.clone()).unwrap());
        node.forget_replica(0).unwrap();
    };

    // Warm up so the slot's permanent disk and partition threads exist and
    // allocator caches settle before sampling.
    for warm in 0..2u128 {
        run_cycle(&mut node, warm);
    }

    let rt_threads_before = node.thread_count();
    let isolated_process = std::env::var_os("NEXTEST").is_some()
        || std::env::var_os("RUST_TEST_THREADS").as_deref() == Some(std::ffi::OsStr::new("1"));
    let threads_before = isolated_process
        .then(|| proc_status_value("Threads:"))
        .flatten();
    let rss_before_kib = isolated_process
        .then(|| proc_status_value("VmRSS:"))
        .flatten();

    for cycle in 2..102u128 {
        run_cycle(&mut node, cycle);
    }

    assert_eq!(
        node.thread_count(),
        rt_threads_before,
        "runtime thread count changed across 100 joins and retirements"
    );

    if isolated_process {
        let threads_after = proc_status_value("Threads:");
        let rss_after_kib = proc_status_value("VmRSS:");
        if let (Some(before), Some(after)) = (threads_before, threads_after) {
            assert_eq!(
                after, before,
                "thread count changed across 100 joins and retirements: {before} -> {after}"
            );
        }
        if let (Some(before), Some(after)) = (rss_before_kib, rss_after_kib) {
            let growth = after.saturating_sub(before);
            assert!(
                growth <= 16 * 1024,
                "resident memory grew by {growth} KiB across 100 joins and retirements \
                 ({before} -> {after} KiB)"
            );
        }
    }
    assert_replica_dirs_empty(&d, 0);
    assert!(!node.replica_running(0));
    assert!(!node.replica_retired(0));
    assert!(node.health().stopped.is_empty());
    node.shutdown();
}

#[test]
fn autonomous_output_retired_drops_replica_and_answers_lower_epoch_notices() {
    use zero_rs_runtime::Storage as _;

    let d = disk();
    {
        let mut storage = DirStorage::new(d.dir("node"));
        let dirs = storage.replica(0).unwrap();
        let initial = zr_wal::SuperblockState {
            cluster_id: 47,
            partition: 0,
            ..zr_wal::SuperblockState::default()
        };
        let mut sb =
            zr_wal::Superblock::format(dirs.meta.clone(), &initial, zr_wal::StoreKind::BatchFiles)
                .unwrap();
        let healing = zr_cluster::GroupArea {
            role: zr_cluster::MemberRole::Member,
            mark: zr_cluster::AreaMark::Healing,
            node: 0,
            stint: 0,
            record: zr_cluster::GroupRecord::formation(
                zr_cluster::Members::formation(3).expect("three formation members"),
            ),
        };
        healing.check().expect("healing area validates");
        let encoded = healing.to_arc();
        for _ in 0..2 {
            sb.begin_write(&initial, Some(&encoded)).unwrap();
            while sb.write_step().unwrap().is_none() {}
        }
    }

    let links = CapturingLinks::new();
    let mut cfg = GroupConfig::new(47, 0, 3, GROUP_SEED);
    cfg.new_group = false;
    cfg.tune = quick;
    let mut node = start(&d, cfg, links.clone(), |c| {
        c.snapshot_every = 4;
        c.follower_idle = Duration::from_millis(5);
    })
    .unwrap();
    assert!(node.replica_running(0));
    assert!(!node.replica_retired(0));

    // Deliver a higher-epoch notice omitting node 0; because the replica booted
    // with a durable healing group area, it retires autonomously via `Output::Retired`.
    let survivors = zr_cluster::Members::from_vec(vec![
        zr_cluster::Member::formation(1),
        zr_cluster::Member::formation(2),
    ])
    .expect("two survivor members");
    let notice_record = zr_cluster::GroupRecord {
        epoch: 2,
        q: 2,
        hash: 0x51a7_u64,
        first_view: 4,
        members: survivors,
    };
    links.deliver(&Message::in_epoch(
        47,
        0,
        1,
        2,
        0,
        4,
        Body::Epoch {
            record: notice_record.to_bytes(),
        },
    ));

    wait_for(|| !node.replica_running(0) && node.replica_retired(0));
    assert!(node.health().stopped.is_empty());
    assert!(answered(node.handle().stats(0)).is_ok());
    assert!(
        node.handle()
            .stats_snapshot(0)
            .unwrap()
            .followers
            .is_empty()
    );
    match answered(node.handle().command("k", Command::Deposit(1))) {
        Outcome::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::NotLeader, "{refusal:?}");
            assert_ne!(refusal.leader, Some(0), "{refusal:?}");
        }
        other => panic!("expected NotLeader on retired partition 0, got {other:?}"),
    }

    // Lower-epoch peer message gets the epoch-2 notice back from the empty-slot loop.
    let _ = links.take_sent();
    links.deliver(&Message::in_epoch(47, 0, 1, 0, 0, 0, Body::StartViewChange));
    let mut notices = Vec::new();
    wait_for(|| {
        notices.extend(links.take_sent());
        !notices.is_empty()
    });
    assert_eq!(notices[0].0, 1);
    assert_eq!(notices[0].1.epoch, 2);
    assert!(matches!(notices[0].1.body, Body::Epoch { .. }));

    // Rejoin is refused until the retired record is forgotten.
    assert!(matches!(
        node.start_replica(0, false),
        Err(RuntimeError::Config(_))
    ));
    node.forget_replica(0).unwrap();
    assert!(!node.replica_retired(0));
    assert_replica_dirs_empty(&d, 0);
    node.start_replica(0, true).unwrap();
    assert!(node.replica_running(0));
    node.shutdown();
}

#[test]
fn partition_zero_system_writes_refused_while_empty_and_resume_after_rejoin() {
    let d = disk();
    let net = Net::new(1);
    let mut cfg = GroupConfig::new(53, 0, 1, GROUP_SEED);
    cfg.new_group = true;
    cfg.tune = quick;
    let mut node = start(&d, cfg, net.links(0), |_| {}).unwrap();

    let mut nodes = vec![Some(node)];
    let (_, first_lsn) = write_system(&nodes, 1, vec![entry(1)]);
    assert!(first_lsn > Lsn::ZERO);
    node = nodes.pop().unwrap().unwrap();

    // Stop partition 0: system writes must be refused with NotLeader and no leader.
    assert!(node.stop_replica(0).unwrap());
    assert!(!node.replica_running(0));
    let err = node
        .system()
        .write(1, vec![entry(2)], PATIENCE)
        .expect_err("system write while partition 0 is empty");
    assert_eq!(err.code, RefusalCode::NotLeader, "{err:?}");
    assert_eq!(err.leader, None, "{err:?}");

    // Rejoin partition 0 and confirm system writes succeed again.
    node.forget_replica(0).unwrap();
    node.start_replica(0, true).unwrap();
    assert!(node.replica_running(0));
    let nodes = [Some(node)];
    let (_, second_lsn) = write_system(&nodes, 1, vec![entry(3)]);
    assert!(second_lsn > Lsn::ZERO);
    for n in nodes {
        n.unwrap().shutdown();
    }
}

#[test]
fn corrupt_blob_on_group_replica_is_quarantined_and_repaired_without_stopping_blob_workers() {
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let nodes: Vec<Option<Runtime<zr_testkit::inbox::Inbox>>> = (0..3u16)
        .map(|me| {
            let store = zr_blob::FileBlobStore::open(
                disks[usize::from(me)].dir("blobs"),
                zr_blob::BlobConfig::default(),
            )
            .unwrap();
            let mut gcfg = GroupConfig::new(164, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = quick_blobs;
            gcfg.blob_copy_timeout = Duration::from_millis(500);
            let rt = Runtime::builder(zr_testkit::inbox::Inbox)
                .partitions(1)
                .configure(|c| {
                    c.blob_ttl = Duration::from_secs(30);
                    c.sweep_every = Duration::from_secs(5);
                    // Disable background scrubbing so serving and client reads
                    // themselves detect, count, quarantine, and repair damage.
                    c.scrub_rate = 0;
                })
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .blobs(store)
                .group(gcfg, net.links(me))
                .start()
                .unwrap();
            Some(rt)
        })
        .collect();

    let deadline = Instant::now() + SETTLE;
    let body_serve = Bytes::from(
        (0..70_000usize)
            .map(|i| ((i * 19 + 3) & 0xff) as u8)
            .collect::<Vec<_>>(),
    );
    let body_healthy = Bytes::from(
        (0..12_000usize)
            .map(|i| ((i * 23 + 7) & 0xff) as u8)
            .collect::<Vec<_>>(),
    );
    let body_client = Bytes::from(
        (0..70_000usize)
            .map(|i| ((i * 29 + 11) & 0xff) as u8)
            .collect::<Vec<_>>(),
    );

    let mut primary = None;
    let mut blob_serve = None;
    while primary.is_none() {
        assert!(Instant::now() < deadline, "no primary accepted blob_serve");
        for (i, slot) in nodes.iter().enumerate() {
            let Some(rt) = slot.as_ref() else {
                continue;
            };
            if rt
                .members(0)
                .ok()
                .and_then(|m| m.active().map(|a| a.consensus_role))
                != Some(zr_cluster::Role::Primary)
            {
                continue;
            }
            let isolated = (i + 2) % 3;
            net.cut(isolated, true);
            match rt
                .handle()
                .store_blob(body_serve.clone())
                .wait_timeout(PATIENCE)
                .unwrap_or_else(|_| panic!("store_blob timed out"))
            {
                Ok(b) => {
                    primary = Some(i);
                    blob_serve = Some(b);
                    break;
                }
                Err(r) if r.code == RefusalCode::NotLeader => {
                    net.cut(isolated, false);
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(r) => panic!("unexpected store_blob refusal on primary {i}: {r:?}"),
            }
        }
        if primary.is_none() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let primary = primary.unwrap();
    let damaged_peer = (primary + 1) % 3;
    let requester = (primary + 2) % 3;
    let blob_serve = blob_serve.unwrap();

    let blob_healthy = nodes[primary]
        .as_ref()
        .unwrap()
        .handle()
        .store_blob(body_healthy.clone())
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("store blob_healthy timed out"))
        .expect("store blob_healthy");
    let blob_client = nodes[primary]
        .as_ref()
        .unwrap()
        .handle()
        .store_blob(body_client.clone())
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("store blob_client timed out"))
        .expect("store blob_client");

    let _ = deliver_inbox_group(&nodes, "alice", 1, blob_serve, deadline);
    let _ = deliver_inbox_group(&nodes, "alice", 2, blob_healthy, deadline);
    let _ = deliver_inbox_group(&nodes, "alice", 3, blob_client, deadline);

    // Wait until `damaged_peer` has pinned all three blobs permanently while
    // `requester` (still cut) holds none.
    wait_for(|| {
        zr_blob::verify_blobs(disks[damaged_peer].dir("blobs").as_ref(), false)
            .is_ok_and(|r| r.is_clean() && r.blobs_checked == 3)
    });
    assert_eq!(
        zr_blob::verify_blobs(disks[requester].dir("blobs").as_ref(), false)
            .unwrap()
            .blobs_checked,
        0
    );

    // Corrupt chunk 1 of `blob_serve` and chunk 0 of `blob_client` on `damaged_peer`.
    let shard_serve = format!("blobs/{}", &blob_serve.hex()[..2]);
    let name_serve = format!("{}-{}.blob", blob_serve.hex(), blob_serve.len);
    assert!(disks[damaged_peer].corrupt(&shard_serve, &name_serve, 52 + 65_536 + 4 + 24, 0x10));
    let shard_client = format!("blobs/{}", &blob_client.hex()[..2]);
    let name_client = format!("{}-{}.blob", blob_client.hex(), blob_client.len);
    assert!(disks[damaged_peer].corrupt(&shard_client, &name_client, 52 + 24, 0x20));

    // Cut `primary` briefly and reconnect `requester` so `requester` pulls from
    // `damaged_peer`: `blob_healthy` must still be served by `damaged_peer`, and
    // `blob_serve` corruption must increment `blob_damage` without stopping
    // `damaged_peer`'s blob service.
    net.cut(primary, true);
    net.cut(requester, false);

    let pending_serve = nodes[requester]
        .as_ref()
        .unwrap()
        .handle()
        .load_blob(blob_serve);
    let got_healthy = nodes[requester]
        .as_ref()
        .unwrap()
        .handle()
        .load_blob(blob_healthy)
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("load_blob healthy timed out"))
        .expect("damaged_peer must still serve healthy blobs");
    assert_eq!(got_healthy, body_healthy);

    wait_for(|| nodes[damaged_peer].as_ref().unwrap().health().blob_damage >= 1);
    assert!(
        nodes[damaged_peer]
            .as_ref()
            .unwrap()
            .health()
            .blob_workers
            .is_empty(),
        "corrupt serving read must not trip_stop blob copier: {:?}",
        nodes[damaged_peer].as_ref().unwrap().health().blob_workers
    );

    // Reconnect `primary`: `requester`'s in-flight load of `blob_serve` completes
    // from `primary`, and client load of corrupt `blob_client` directly on
    // `damaged_peer` succeeds via peer fetch while repairing both local files.
    net.cut(primary, false);
    let got_serve_on_req = pending_serve
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("requester load_blob timed out"))
        .expect("requester must fetch blob_serve once primary reconnects");
    assert_eq!(got_serve_on_req, body_serve);

    let got_client = nodes[damaged_peer]
        .as_ref()
        .unwrap()
        .handle()
        .load_blob(blob_client)
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("client load_blob on damaged_peer timed out"))
        .expect("client load on damaged_peer must fetch from healthy peer");
    assert_eq!(got_client, body_client);

    let repair_deadline = Instant::now() + SETTLE;
    while !(nodes
        .iter()
        .flatten()
        .all(|n| n.health().blobs_whole && n.health().blobs_wanted == 0)
        && disks.iter().all(|d| {
            zr_blob::verify_blobs(d.dir("blobs").as_ref(), false)
                .is_ok_and(|r| r.is_clean() && r.blobs_checked == 3)
        }))
    {
        assert!(
            Instant::now() < repair_deadline,
            "timed out waiting for blob repair"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let health = nodes[damaged_peer].as_ref().unwrap().health();
    assert!(health.blob_damage >= 2, "{health:?}");
    let serve_unit = format!("{}:{}", blob_serve.hex(), blob_serve.len);
    let client_unit = format!("{}:{}", blob_client.hex(), blob_client.len);
    assert!(
        health.last_blob_damage.iter().any(|d| d.unit == serve_unit)
            && health
                .last_blob_damage
                .iter()
                .any(|d| d.unit == client_unit),
        "expected both damaged blobs in last_blob_damage: {health:?}"
    );
    assert!(health.blob_workers.is_empty(), "{health:?}");
    assert!(
        disks[damaged_peer]
            .dir("blobs")
            .exists("joined.mark")
            .unwrap(),
        "joined.mark must be restored once background repair completes"
    );

    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

fn corrupt_all_snapshots(disk: &SimDisk) -> usize {
    let names = snapshots(disk);
    assert!(!names.is_empty(), "expected at least one snapshot on disk");
    for name in &names {
        assert!(
            disk.corrupt("node/p0000/replica/snap", name, 12, 0xff),
            "failed to corrupt snapshot {name}"
        );
    }
    names.len()
}

#[test]
fn a_backup_whose_installed_snapshot_is_corrupted_fetches_a_replacement_and_follows_again() {
    fn fast_release(c: &mut ReplicaConfig) {
        quick(c);
        c.release_step = 4;
    }
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    let config = |me: usize, new_group: bool| {
        let mut cfg = GroupConfig::new(7, me as u16, 3, GROUP_SEED);
        cfg.new_group = new_group;
        cfg.tune = fast_release;
        cfg
    };
    let mut nodes: Vec<Option<Runtime<Ledger>>> = (0..3)
        .map(|me| Some(start(&disks[me], config(me, true), net.links(me as u16), often).unwrap()))
        .collect();
    let mut total = 0u64;
    let mut primary = 0usize;
    for i in 1..=60u64 {
        total += i;
        let (at, now) = deposit(&nodes, "gil", u128::from(i), i);
        assert_eq!(now, total);
        primary = at;
    }

    // Stop one backup and bring it back on a blank disk after the surviving
    // quorum releases batch 1 behind snapshots, forcing a peer snapshot install.
    let lost = (primary + 1) % 3;
    nodes[lost].take().unwrap().shutdown();
    for i in 61..=140u64 {
        total += i;
        assert_eq!(deposit(&nodes, "gil", u128::from(i), i).1, total);
    }

    let fresh = disk();
    net.restart(lost);
    nodes[lost] = Some(start(&fresh, config(lost, false), net.links(lost as u16), often).unwrap());
    let mut next = 141u64;
    let deadline = Instant::now() + PATIENCE;
    while nodes[lost]
        .as_ref()
        .unwrap()
        .installed_snapshot_lsn(0)
        .unwrap_or(Lsn::ZERO)
        == Lsn::ZERO
        || batches(&fresh).is_empty()
    {
        assert!(
            Instant::now() < deadline,
            "backup did not install initial peer snapshot"
        );
        total += next;
        assert_eq!(deposit(&nodes, "gil", u128::from(next), next).1, total);
        next += 1;
        std::thread::sleep(Duration::from_millis(5));
    }
    wait_until("backup standby healthy after initial install", || {
        let rt = nodes[lost].as_ref().unwrap();
        rt.health().followers.is_empty() && !snapshots(&fresh).is_empty()
    });

    // Stop the backup, corrupt every snapshot on its disk (whose log starts
    // past `base > 0` with no incarnation boundary), and restart it.
    nodes[lost].take().unwrap().shutdown();
    let sb = superblock(&fresh);
    assert!(sb.base > Lsn::ZERO && !sb.recovering, "{sb:?}");
    let corrupted = corrupt_all_snapshots(&fresh);
    assert!(corrupted >= 1);

    net.restart(lost);
    nodes[lost] = Some(start(&fresh, config(lost, false), net.links(lost as u16), often).unwrap());

    // Even with no incarnation boundaries, the restarted backup must request
    // and install a fresh peer snapshot and resume following cleanly.
    let repair_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[lost]
        .as_ref()
        .unwrap()
        .installed_snapshot_lsn(0)
        .unwrap_or(Lsn::ZERO)
        == Lsn::ZERO
    {
        assert!(
            Instant::now() < repair_deadline,
            "restarted backup with corrupted snapshot below base never installed a peer snapshot"
        );
        total += next;
        assert_eq!(deposit(&nodes, "gil", u128::from(next), next).1, total);
        next += 1;
        std::thread::sleep(Duration::from_millis(10));
    }
    total += next;
    assert_eq!(deposit(&nodes, "gil", u128::from(next), next).1, total);
    next += 1;
    wait_until("restarted backup standby caught up after repair", || {
        let health = nodes[lost].as_ref().unwrap().health();
        health.followers.is_empty()
            && !health.follower_lag.is_empty()
            && health.follower_lag.iter().all(|s| s.records == 0)
    });
    assert_eq!(lead(&nodes, &net, lost, "gil"), total);
    total += next;
    let (at, now) = deposit(&nodes, "gil", u128::from(next), next);
    assert_eq!((at, now), (lost, total));

    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn a_primary_elected_with_a_corrupted_snapshot_below_base_steps_down_within_transfer_timeout() {
    fn tuned(c: &mut ReplicaConfig) {
        quick(c);
        c.release_step = 4;
        c.transfer_timeout = Some(500 * MS);
    }
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    let config = |me: usize, new_group: bool| {
        let mut cfg = GroupConfig::new(7, me as u16, 3, GROUP_SEED);
        cfg.new_group = new_group;
        cfg.tune = tuned;
        cfg
    };
    let mut nodes: Vec<Option<Runtime<Ledger>>> = (0..3)
        .map(|me| Some(start(&disks[me], config(me, true), net.links(me as u16), often).unwrap()))
        .collect();
    let mut total = 0u64;
    let mut primary = 0usize;
    for i in 1..=60u64 {
        total += i;
        let (at, now) = deposit(&nodes, "gil", u128::from(i), i);
        assert_eq!(now, total);
        primary = at;
    }

    let lost = (primary + 1) % 3;
    nodes[lost].take().unwrap().shutdown();
    for i in 61..=140u64 {
        total += i;
        assert_eq!(deposit(&nodes, "gil", u128::from(i), i).1, total);
    }

    let fresh = disk();
    net.restart(lost);
    nodes[lost] = Some(start(&fresh, config(lost, false), net.links(lost as u16), often).unwrap());
    let mut next = 141u64;
    let deadline = Instant::now() + PATIENCE;
    while nodes[lost]
        .as_ref()
        .unwrap()
        .installed_snapshot_lsn(0)
        .unwrap_or(Lsn::ZERO)
        == Lsn::ZERO
        || batches(&fresh).is_empty()
    {
        assert!(
            Instant::now() < deadline,
            "backup did not install initial peer snapshot"
        );
        total += next;
        assert_eq!(deposit(&nodes, "gil", u128::from(next), next).1, total);
        next += 1;
        std::thread::sleep(Duration::from_millis(5));
    }

    // Restart `lost` with its snapshots below `base` corrupted while snapshot
    // frames are blocked on the wire so it cannot rebuild its standby yet.
    nodes[lost].take().unwrap().shutdown();
    assert!(superblock(&fresh).base > Lsn::ZERO);
    corrupt_all_snapshots(&fresh);
    net.drop_snaps(true);

    net.restart(lost);
    nodes[lost] = Some(start(&fresh, config(lost, false), net.links(lost as u16), often).unwrap());

    // Commit one more deposit and wait until `lost` catches up to the consensus
    // log head before transferring leadership to `lost`.
    total += next;
    let (leader_now, got) = deposit(&nodes, "gil", u128::from(next), next);
    assert_eq!(got, total);
    next += 1;
    assert_ne!(leader_now, lost);

    wait_until("restarted lost catches up to consensus log head", || {
        let want = nodes[leader_now]
            .as_ref()
            .and_then(|rt| rt.members(0).ok())
            .and_then(|m| m.active().map(|a| a.commit))
            .unwrap_or(0);
        want > 0
            && nodes[lost]
                .as_ref()
                .and_then(|rt| rt.members(0).ok())
                .and_then(|m| m.active().map(|a| a.held >= want))
                .unwrap_or(false)
    });

    // Wait until `lost` actually takes leadership in its new view (re-requesting
    // transfer if an attempt expires under load), then verify that because it
    // cannot build an engine while snapshot frames are blocked, it gives up
    // leadership within `transfer_timeout` so a healthy peer serves.
    let elect_deadline = Instant::now() + Duration::from_secs(15);
    let mut last_xfer = Instant::now() - Duration::from_secs(1);
    let elected_view = loop {
        assert!(
            Instant::now() < elect_deadline,
            "lost did not become primary after transfer_leadership"
        );
        if let Ok(m) = nodes[lost].as_ref().unwrap().members(0)
            && let Some(active) = m.active()
            && active.consensus_role == zr_cluster::Role::Primary
        {
            break active.view;
        }
        if last_xfer.elapsed() >= Duration::from_millis(600) {
            for (idx, rt) in nodes.iter().enumerate() {
                if idx != lost
                    && let Some(rt) = rt
                    && rt.transfer_leadership(0, lost as u16).is_ok()
                {
                    last_xfer = Instant::now();
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    };

    let step_down_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(
            Instant::now() < step_down_deadline,
            "engine-less primary never stepped down within transfer_timeout"
        );
        if let Ok(m) = nodes[lost].as_ref().unwrap().members(0)
            && let Some(active) = m.active()
            && active.view > elected_view
            && active.consensus_role != zr_cluster::Role::Primary
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    total += next;
    let (served_by, got) = deposit_until(
        &nodes,
        "gil",
        u128::from(next),
        next,
        Instant::now() + Duration::from_secs(15),
    );
    next += 1;
    assert_ne!(served_by, lost);
    assert_eq!(got, total);

    // Once snapshot frames can travel again, `lost` installs a peer snapshot,
    // catches up its standby, and serves when elected primary.
    net.drop_snaps(false);
    wait_until("lost installs peer snapshot once unblocked", || {
        let rt = nodes[lost].as_ref().unwrap();
        rt.installed_snapshot_lsn(0).unwrap_or(Lsn::ZERO) > Lsn::ZERO
            && rt.health().followers.is_empty()
    });
    assert_eq!(lead(&nodes, &net, lost, "gil"), total);
    total += next;
    assert_eq!(
        deposit(&nodes, "gil", u128::from(next), next),
        (lost, total)
    );

    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}
