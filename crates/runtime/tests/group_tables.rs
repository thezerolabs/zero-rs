//! Applications with tables inside a replication group: commands, queries,
//! range loads, edge hints, standby readers on primary and backups, failovers,
//! uncommitted rollback, crash and restart, snapshot installation, reader
//! budget accounting across snapshot installation, and limit breaches.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Call, DirStorage, EdgeEvent, GroupConfig, Inbound, Origin, Outcome, PeerLinks, QueryMode,
    ReplicaConfig, ReplicaDirs, Runtime, RuntimeConfig, RuntimeError, Storage,
};
use zr_base::SmallBytes;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, KeyRange, Log, Lsn,
    PartitionId, QueryCtx, RefusalCode, RoutingSeed, SnapshotStore, StoreError, TableId, TableSpec,
    limits,
};
use zr_io::{DirLock, Faults, SimClock, SimDisk};
use zr_state::{Behind, ExpiredReason, Page, ReadError};
use zr_testkit::shelf::{Answer, COUNTS, Command, ITEMS, Query, Shelf, TAGS, number};

/// Routing seed shared by the groups these tests start.
const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([19; 16]);

const MS: u64 = 1_000_000;

/// Far longer than any single request takes when the group is healthy.
const PATIENCE: Duration = Duration::from_secs(20);

/// Guard against a group that never chooses a primary under load.
const SETTLE: Duration = Duration::from_secs(60);

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 250 * MS;
    c.request_timeout = 50 * MS;
}

fn quick_leases(c: &mut ReplicaConfig) {
    quick(c);
    c.query_mode = QueryMode::Lease;
}

fn small_log(c: &mut ReplicaConfig) {
    quick(c);
    c.pipeline = 8;
    c.max_batches = 64;
    c.release_step = 4;
    c.catch_up_room = Some(0);
}

fn compact_tables(cfg: &mut RuntimeConfig) {
    cfg.engine.state_table_bytes = 8 << 20;
    cfg.engine.pin_bytes = 16 << 20;
    cfg.loaders = 1;
}

fn often(cfg: &mut RuntimeConfig) {
    compact_tables(cfg);
    cfg.snapshot_every = 8;
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

enum Node {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

/// In-process network for a replication group whose links can isolate any node.
struct Net {
    nodes: Mutex<Vec<Node>>,
    cut: Mutex<Vec<bool>>,
}

impl Net {
    fn new(n: usize) -> Arc<Net> {
        Arc::new(Net {
            nodes: Mutex::new((0..n).map(|_| Node::Waiting(VecDeque::new())).collect()),
            cut: Mutex::new(vec![false; n]),
        })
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

fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn start_node(
    disk: &SimDisk,
    partitions: u32,
    group: GroupConfig,
    links: Arc<dyn PeerLinks>,
    change: impl FnOnce(&mut RuntimeConfig),
) -> Result<Runtime<Shelf>, RuntimeError> {
    Runtime::builder(Shelf::new())
        .partitions(partitions)
        .configure(change)
        .storage(DirStorage::new(disk.dir("node")))
        .group(group, links)
        .start()
}

fn group_cfg(me: u16, replicas: u16, new_group: bool, tune: fn(&mut ReplicaConfig)) -> GroupConfig {
    let mut cfg = GroupConfig::new(11, me, replicas, GROUP_SEED);
    cfg.new_group = new_group;
    cfg.tune = tune;
    cfg
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("no answer within {PATIENCE:?}"))
}

fn ask(
    nodes: &[Option<Runtime<Shelf>>],
    deadline: Instant,
    mut send: impl FnMut(&Runtime<Shelf>) -> Outcome<Shelf>,
) -> (usize, Outcome<Shelf>) {
    let mut at = 0;
    loop {
        assert!(Instant::now() < deadline, "no node accepted the request");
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
                    thread::sleep(Duration::from_millis(2));
                }
            },
            RefusalCode::Overloaded | RefusalCode::Stopped | RefusalCode::ShuttingDown => {
                assert!(
                    !refusal.detail.contains("load_wait_ms"),
                    "unexpected load timeout refusal: {refusal:?}"
                );
                at = (at + 1) % nodes.len();
                thread::sleep(Duration::from_millis(2));
            }
            _ => panic!("unexpected refusal {refusal:?}"),
        }
    }
}

fn send_cmd(
    nodes: &[Option<Runtime<Shelf>>],
    key: &[u8],
    idem: Option<u128>,
    cmd: Command,
) -> (usize, Lsn, u64) {
    let (at, outcome) = ask(nodes, Instant::now() + SETTLE, |node| {
        let handle = node.handle();
        let call = match idem {
            Some(id) => handle.command_once(key, IdemKey(id), cmd.clone()),
            None => handle.command(key, cmd.clone()),
        };
        answered(call)
    });
    match outcome {
        Outcome::Accepted {
            position, reply, ..
        } => (at, position.lsn, reply),
        other => panic!("expected Accepted, got {other:?}"),
    }
}

fn send_query(nodes: &[Option<Runtime<Shelf>>], key: &[u8], query: Query) -> (usize, Lsn, Answer) {
    let (at, outcome) = ask(nodes, Instant::now() + SETTLE, |node| {
        answered(node.handle().query(key, query.clone()))
    });
    match outcome {
        Outcome::Answer {
            position, answer, ..
        } => (at, position.lsn, answer),
        other => panic!("expected Answer, got {other:?}"),
    }
}

fn item_key(n: u64) -> Vec<u8> {
    format!("item-{n:05}").into_bytes()
}

fn u64_val(n: u64) -> Vec<u8> {
    n.to_le_bytes().to_vec()
}

fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + SETTLE;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn replica_dir(disk: &SimDisk, name: &str) -> Arc<dyn zr_io::Dir> {
    disk.dir("node")
        .subdir("p0000")
        .and_then(|p| p.subdir("replica"))
        .and_then(|r| r.subdir(name))
        .unwrap()
}

fn replica_batches(disk: &SimDisk) -> Vec<u64> {
    let mut firsts: Vec<u64> = replica_dir(disk, "batches")
        .list()
        .unwrap_or_default()
        .iter()
        .filter_map(|name| zr_store::batches::batch_of(name))
        .collect();
    firsts.sort_unstable();
    firsts
}

fn replica_snapshots(disk: &SimDisk) -> Vec<String> {
    let mut names = replica_dir(disk, "snap").list().unwrap_or_default();
    names.retain(|name| name.ends_with(".snap"));
    names.sort();
    names
}

fn superblock_base(disk: &SimDisk) -> Lsn {
    zr_wal::Superblock::open_with_area(replica_dir(disk, "meta"))
        .unwrap()
        .state()
        .base
}

/// Moves leadership of partition 0 onto `target` by briefly isolating the
/// current leader until `target` accepts a query.
fn elect(nodes: &[Option<Runtime<Shelf>>], net: &Net, target: usize) {
    let deadline = Instant::now() + SETTLE;
    loop {
        assert!(
            Instant::now() < deadline,
            "node {target} never became primary"
        );
        let node = nodes[target].as_ref().expect("target is running");
        match answered(node.handle().query("probe", Query::Item(b"probe".to_vec()))) {
            Outcome::Answer { .. } => {
                for i in 0..nodes.len() {
                    net.cut(i, false);
                }
                return;
            }
            Outcome::Refused(r) if r.code == RefusalCode::NotLeader => {
                if let Some(leader) = r.leader.map(usize::from)
                    && leader != target
                {
                    net.cut(leader, true);
                    thread::sleep(Duration::from_millis(350));
                    net.cut(leader, false);
                } else {
                    thread::sleep(Duration::from_millis(25));
                }
            }
            Outcome::Refused(r) if r.code == RefusalCode::Overloaded => {
                thread::sleep(Duration::from_millis(10));
            }
            other => panic!("unexpected probe outcome: {other:?}"),
        }
    }
}

fn shutdown_all<A: App>(nodes: Vec<Option<Runtime<A>>>) {
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

/// A `Storage` wrapper whose replica directories omit the snapshot directory.
struct NoReplicaSnapshots(DirStorage);

impl Storage for NoReplicaSnapshots {
    fn lock(&mut self) -> Result<Option<DirLock>, RuntimeError> {
        self.0.lock()
    }

    fn check_partitions(&mut self, partitions: u32) -> Result<(), StoreError> {
        self.0.check_partitions(partitions)
    }

    fn runs(
        &mut self,
        build: &mut dyn FnMut(&zero_rs_runtime::RunBook) -> zero_rs_runtime::RunEntry,
    ) -> Result<Option<zero_rs_runtime::RunBook>, StoreError> {
        self.0.runs(build)
    }

    fn check_routing(
        &mut self,
        partitions: u32,
        given: Option<RoutingSeed>,
    ) -> Result<RoutingSeed, StoreError> {
        self.0.check_routing(partitions, given)
    }

    fn check_partition_routing(
        &mut self,
        partitions: u32,
        given: Option<RoutingSeed>,
        rule: zr_core::PartitionRule,
    ) -> Result<(RoutingSeed, zr_core::PartitionRule), StoreError> {
        self.0.check_partition_routing(partitions, given, rule)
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

    fn replica(&mut self, partition: PartitionId) -> Result<ReplicaDirs, RuntimeError> {
        let mut dirs = self.0.replica(partition)?;
        dirs.snapshots = None;
        Ok(dirs)
    }
}

#[test]
fn a_group_without_a_snapshot_store_refuses_an_application_with_tables() {
    let d = disk();
    let net = Net::new(1);
    let err = match Runtime::builder(Shelf::new())
        .partitions(1)
        .configure(compact_tables)
        .storage(NoReplicaSnapshots(DirStorage::new(d.dir("node"))))
        .group(group_cfg(0, 1, true, quick), net.links(0))
        .start()
    {
        Ok(_) => panic!("a group without a snapshot store must refuse tables"),
        Err(err) => err,
    };
    match err {
        RuntimeError::Config(why) => assert!(
            why.contains("snapshot store"),
            "expected snapshot store refusal, got: {why}"
        ),
        other => panic!("expected Config error, got {other:?}"),
    }
}

#[test]
fn a_group_of_three_serves_all_table_operations_range_loads_and_readers() {
    for tune in [quick as fn(&mut ReplicaConfig), quick_leases] {
        let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
        let net = Net::new(3);
        let nodes: Vec<Option<Runtime<Shelf>>> = (0..3u16)
            .map(|me| {
                Some(
                    start_node(
                        &disks[usize::from(me)],
                        2,
                        group_cfg(me, 3, true, tune),
                        net.links(me),
                        compact_tables,
                    )
                    .expect("group node with tables starts"),
                )
            })
            .collect();

        // Pick one routing key on each partition so all operations stay inside
        // their partition's tables while both partitions share one loader.
        let handle0 = nodes[0].as_ref().unwrap().handle();
        let mut part_keys = [Vec::new(), Vec::new()];
        for n in 0u64..1000 {
            let k = format!("route-{n}").into_bytes();
            let p = handle0.partition_of(&k) as usize;
            if part_keys[p].is_empty() {
                part_keys[p] = k;
                if !part_keys[0].is_empty() && !part_keys[1].is_empty() {
                    break;
                }
            }
        }
        let rk = &part_keys[0];
        let rk1 = &part_keys[1];

        // Put 12 items (values 1..=12), bump item 1 (1 -> 2), delete item 2,
        // take item 3 (replies 3), clear items [4, 7).
        for i in 1..=12u64 {
            send_cmd(
                &nodes,
                rk,
                Some(u128::from(i)),
                Command::Put {
                    item: item_key(i),
                    value: u64_val(i),
                },
            );
        }
        assert_eq!(
            send_cmd(&nodes, rk, Some(100), Command::Bump { item: item_key(1) }).2,
            1
        );
        send_cmd(&nodes, rk, Some(101), Command::Del { item: item_key(2) });
        assert_eq!(
            send_cmd(&nodes, rk, Some(102), Command::Take { item: item_key(3) }).2,
            3
        );
        send_cmd(
            &nodes,
            rk,
            Some(103),
            Command::Clear {
                from: item_key(4),
                to: item_key(7),
            },
        );
        // Remaining items: 1->2, 7->7, 8->8, 9->9, 10->10, 11->11, 12->12 (sum = 59).
        let (_, _, sum) = send_cmd(
            &nodes,
            rk,
            Some(104),
            Command::Sum {
                from: item_key(1),
                to: item_key(20),
                tag: b"sum-all".to_vec(),
            },
        );
        assert_eq!(sum, 59);

        // Blind counter adds, count read, named copy, Five, and timer Remind.
        send_cmd(
            &nodes,
            rk,
            Some(105),
            Command::Add {
                counter: b"hits".to_vec(),
                n: 40,
            },
        );
        send_cmd(
            &nodes,
            rk,
            Some(106),
            Command::Add {
                counter: b"hits".to_vec(),
                n: -5,
            },
        );
        assert_eq!(
            send_cmd(
                &nodes,
                rk,
                Some(107),
                Command::Count {
                    counter: b"hits".to_vec(),
                    tag: b"hits-tag".to_vec(),
                },
            )
            .2,
            35
        );
        send_cmd(
            &nodes,
            rk,
            Some(108),
            Command::Copy {
                item: item_key(10),
                tag: b"copy-10".to_vec(),
            },
        );
        let (_, _, prev) = send_cmd(
            &nodes,
            rk,
            Some(109),
            Command::Five {
                item: item_key(11),
                counter: b"hits".to_vec(),
                tag: b"five-11".to_vec(),
            },
        );
        assert_eq!(prev, 11);

        // Timer set (1 ms) bumps item 12 (12 -> 13), and a second timer is cancelled.
        send_cmd(
            &nodes,
            rk,
            Some(110),
            Command::Remind {
                id: 1,
                after: MS,
                item: item_key(12),
            },
        );
        send_cmd(
            &nodes,
            rk,
            Some(111),
            Command::Remind {
                id: 2,
                after: 5_000 * MS,
                item: item_key(7),
            },
        );
        let (_, at0, _) = send_cmd(&nodes, rk, Some(112), Command::Forget { id: 2 });

        // Exercise partition 1 too (shares the single loader thread).
        let (_, at1, _) = send_cmd(
            &nodes,
            rk1,
            Some(200),
            Command::Put {
                item: b"p1-key".to_vec(),
                value: u64_val(777),
            },
        );
        assert_eq!(
            send_cmd(
                &nodes,
                rk1,
                Some(201),
                Command::Sum {
                    from: b"p1-".to_vec(),
                    to: b"p2-".to_vec(),
                    tag: b"p1-sum".to_vec(),
                },
            )
            .2,
            777
        );

        // Wait for timer 1 to bump item 12 to 13.
        wait_until("timer bumps item 12", || {
            matches!(
                send_query(&nodes, rk, Query::Item(item_key(12))).2,
                Answer::Value(Some(v)) if number(&v) == 13
            )
        });

        // Range query through the loader.
        let (_, settled_at, rows) = send_query(&nodes, rk, Query::Scan(item_key(1), item_key(20)));
        assert_eq!(
            rows,
            Answer::Rows(vec![
                (item_key(1), u64_val(2)),
                (item_key(7), u64_val(7)),
                (item_key(8), u64_val(8)),
                (item_key(9), u64_val(9)),
                (item_key(10), u64_val(10)),
                (item_key(11), u64_val(12)),
                (item_key(12), u64_val(13)),
            ])
        );
        // Timer 1 (1 ms) may already have fired before Forget returned `at0`.
        assert!(settled_at >= at0);
        assert_eq!(
            send_query(&nodes, rk, Query::Count(b"hits".to_vec())).2,
            Answer::Count(36)
        );
        assert_eq!(
            send_query(&nodes, rk, Query::Tag(b"copy-10".to_vec())).2,
            Answer::Value(Some(u64_val(10)))
        );

        // Standby readers on EVERY replica (primary and both backups) match.
        let mut held_views = Vec::new();
        for (idx, node) in nodes.iter().enumerate() {
            let h = node.as_ref().unwrap().handle();
            assert!(h.reader(2).is_none());
            let r0 = h.reader(0).expect("partition 0 has a reader");
            let view = r0
                .wait(settled_at, PATIENCE)
                .unwrap_or_else(|e| panic!("node {idx} reader 0 wait failed: {e:?}"));
            assert!(view.position() >= settled_at);
            let mut buf = Vec::new();
            assert!(view.get(ITEMS, &item_key(12), &mut buf).unwrap());
            assert_eq!(number(&buf), 13);
            assert!(!view.get(ITEMS, &item_key(5), &mut buf).unwrap());
            assert!(view.get(TAGS, b"copy-10", &mut buf).unwrap());
            assert_eq!(number(&buf), 10);
            let mut lanes = [0i128; 1];
            assert!(view.count(COUNTS, b"hits", &mut lanes).unwrap());
            assert_eq!(lanes[0], 36);

            let mut page = Page::new(16, 4096);
            assert!(view.scan(ITEMS, KeyRange::all(), None, &mut page).unwrap());
            assert_eq!(page.len(), 7);

            // Waiting past committed times out with Behind.
            let err = r0
                .wait(Lsn(view.position().0 + 10_000), Duration::from_millis(20))
                .unwrap_err();
            match err {
                ReadError::Behind(Behind { reached }) => assert!(reached >= settled_at),
                other => panic!("expected Behind, got {other:?}"),
            }

            let r1 = h.reader(1).expect("partition 1 has a reader");
            let v1 = r1.wait(at1, PATIENCE).expect("node reader 1 sees put");
            assert!(v1.get(ITEMS, b"p1-key", &mut buf).unwrap());
            assert_eq!(number(&buf), 777);

            held_views.push((r0, view));
            assert!(node.as_ref().unwrap().health().is_ok());
        }

        shutdown_all(nodes);

        // Every held view reports Closed after shutdown.
        let mut buf = Vec::new();
        for (reader, view) in held_views {
            match view.get(ITEMS, &item_key(1), &mut buf) {
                Err(ReadError::Expired(exp)) => assert_eq!(exp.reason, ExpiredReason::Closed),
                other => panic!("expected Closed after shutdown, got {other:?}"),
            }
            match reader.view() {
                Err(ReadError::Expired(exp)) => assert_eq!(exp.reason, ExpiredReason::Closed),
                other => panic!("expected Closed on new view after shutdown, got {other:?}"),
            }
        }
    }
}

#[test]
fn failover_promotes_at_head_with_range_delete_cold_add_and_named_copy_and_discards_stale_loads() {
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    // Long publish_gap: backups will not have published the tail of the log
    // before promotion unless copying the standby updates the loader's slot.
    let long_gap = |cfg: &mut RuntimeConfig| {
        compact_tables(cfg);
        cfg.publish_gap = Duration::from_secs(60);
        cfg.publish_floor = Duration::from_millis(1);
    };
    let nodes: Vec<Option<Runtime<Shelf>>> = (0..3u16)
        .map(|me| {
            Some(
                start_node(
                    &disks[usize::from(me)],
                    1,
                    group_cfg(me, 3, true, quick),
                    net.links(me),
                    long_gap,
                )
                .expect("node starts"),
            )
        })
        .collect();

    let (primary, _, _) = send_cmd(
        &nodes,
        b"k",
        Some(1),
        Command::Put {
            item: item_key(1),
            value: u64_val(10),
        },
    );
    for i in 2..=6u64 {
        send_cmd(
            &nodes,
            b"k",
            Some(u128::from(i)),
            Command::Put {
                item: item_key(i),
                value: u64_val(i * 10),
            },
        );
    }
    // End the view with a range deletion, a blind counter add, and a named copy.
    send_cmd(
        &nodes,
        b"k",
        Some(10),
        Command::Clear {
            from: item_key(2),
            to: item_key(5),
        },
    );
    send_cmd(
        &nodes,
        b"k",
        Some(11),
        Command::Add {
            counter: b"cold".to_vec(),
            n: 99,
        },
    );
    let (_, head_before, _) = send_cmd(
        &nodes,
        b"k",
        Some(12),
        Command::Copy {
            item: item_key(6),
            tag: b"copied-6".to_vec(),
        },
    );

    // Isolate the primary and send it an uncommitted write; it must NEVER become
    // visible to any reader, including the isolated primary's own reader.
    net.cut(primary, true);
    let old_primary_handle = nodes[primary].as_ref().unwrap().handle();
    let uncommitted = old_primary_handle.command(
        "k",
        Command::Put {
            item: b"ghost".to_vec(),
            value: u64_val(999),
        },
    );

    // Wait for a new primary among the other two nodes. Its very first range
    // load (Sum) must read from the standby copy's version (even with 60s gap)
    // with zero load_wait_ms refusals.
    let (next, sum_lsn, sum) = send_cmd(
        &nodes,
        b"k",
        Some(13),
        Command::Sum {
            from: item_key(1),
            to: item_key(10),
            tag: b"after-failover".to_vec(),
        },
    );
    assert_ne!(next, primary);
    // Remaining items: 1->10, 5->50, 6->60 => sum = 120.
    assert_eq!(sum, 120);
    assert_eq!(
        send_query(&nodes, b"k", Query::Count(b"cold".to_vec())).2,
        Answer::Count(99)
    );
    assert_eq!(
        send_query(&nodes, b"k", Query::Tag(b"copied-6".to_vec())).2,
        Answer::Value(Some(u64_val(60)))
    );
    assert_eq!(
        send_query(&nodes, b"k", Query::Item(b"ghost".to_vec())).2,
        Answer::Value(None)
    );

    // Heal the old primary; its uncommitted write is refused NotLeader and
    // absent from its own reader after catching up.
    net.cut(primary, false);
    match answered(uncommitted) {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::NotLeader, "{r:?}"),
        other => panic!("uncommitted command on cut primary was not refused: {other:?}"),
    }
    let old_reader = old_primary_handle.reader(0).unwrap();
    let view = old_reader
        .wait(sum_lsn, PATIENCE)
        .expect("old primary reader catches up after heal");
    assert!(view.position() >= sum_lsn && sum_lsn > head_before);
    let mut buf = Vec::new();
    assert!(!view.get(ITEMS, b"ghost", &mut buf).unwrap());

    // Drive concurrent range loads and EdgePort hints across repeated failovers
    // back and forth (including re-promoting the original primary) to prove
    // stale LoadJobs from dropped engines never panic a newly promoted engine
    // and hint jobs return to the loader pool.
    let stop = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::new();
    for t in 0..2u64 {
        let handles: Vec<_> = nodes.iter().map(|n| n.as_ref().unwrap().handle()).collect();
        let stop = stop.clone();
        workers.push(thread::spawn(move || {
            let mut i = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let target = ((t + i) % 3) as usize;
                let cmd = if i.is_multiple_of(2) {
                    Command::Sum {
                        from: item_key(1),
                        to: item_key(10),
                        tag: format!("t-{t}-{}", i % 8).into_bytes(),
                    }
                } else {
                    Command::Bump {
                        item: format!("hot-{t}-{}", i % 16).into_bytes(),
                    }
                };
                match handles[target].command("k", cmd).wait_timeout(PATIENCE) {
                    Ok(Outcome::Accepted { .. } | Outcome::Refused(_)) => {}
                    Ok(other) => panic!("unexpected concurrent outcome: {other:?}"),
                    Err(_) => panic!("concurrent command timed out after {PATIENCE:?}"),
                }
                i += 1;
            }
        }));
    }

    let mut ports: Vec<_> = nodes
        .iter()
        .map(|n| n.as_ref().unwrap().edge(|| {}).expect("edge port"))
        .collect();
    for round in 0..4usize {
        let target = (primary + round) % 3;
        elect(&nodes, &net, target);
        // Send 25 cold-key hints through the edge port on the new primary.
        for j in 0..25u64 {
            let req = (round as u64) * 100 + j + 1;
            let k = format!("edge-{round}-{j}").into_bytes();
            if ports[target]
                .command(
                    1,
                    req,
                    Origin::key(b"k".as_slice()),
                    None,
                    Command::Bump { item: k },
                )
                .is_err()
            {
                continue;
            }
            let deadline = Instant::now() + PATIENCE;
            loop {
                match ports[target].poll() {
                    Some(EdgeEvent::Outcome { request, .. }) if request == req => break,
                    Some(_) => {}
                    None => {
                        assert!(Instant::now() < deadline, "edge request {req} timed out");
                        thread::sleep(Duration::from_micros(100));
                    }
                }
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.join().unwrap();
    }
    drop(ports);

    // Every node remains healthy and agrees on all table keys.
    let (_, final_lsn, final_sum) = send_cmd(
        &nodes,
        b"k",
        Some(9999),
        Command::Sum {
            from: item_key(1),
            to: item_key(10),
            tag: b"final".to_vec(),
        },
    );
    assert_eq!(final_sum, 120);
    for (idx, node) in nodes.iter().enumerate() {
        let rt = node.as_ref().unwrap();
        assert!(
            rt.health().is_ok(),
            "node {idx} unhealthy: {:?}",
            rt.health()
        );
        let v = rt
            .handle()
            .reader(0)
            .unwrap()
            .wait(final_lsn, PATIENCE)
            .unwrap();
        assert!(v.get(TAGS, b"final", &mut buf).unwrap());
        assert_eq!(number(&buf), 120);
        assert!(!v.get(ITEMS, b"ghost", &mut buf).unwrap());
    }
    shutdown_all(nodes);
}

#[test]
fn crash_and_restart_keeps_tables_across_group_and_seeds_readers() {
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    let no_shutdown_snap = |cfg: &mut RuntimeConfig| {
        often(cfg);
        cfg.snapshot_on_shutdown = false;
    };
    let mut nodes: Vec<Option<Runtime<Shelf>>> = (0..3u16)
        .map(|me| {
            Some(
                start_node(
                    &disks[usize::from(me)],
                    1,
                    group_cfg(me, 3, true, quick),
                    net.links(me),
                    no_shutdown_snap,
                )
                .unwrap(),
            )
        })
        .collect();

    let mut primary = 0;
    for i in 1..=20u64 {
        primary = send_cmd(
            &nodes,
            b"k",
            Some(u128::from(i)),
            Command::Put {
                item: item_key(i),
                value: u64_val(i),
            },
        )
        .0;
    }
    wait_until("snapshots saved on every node", || {
        disks.iter().all(|d| !replica_snapshots(d).is_empty())
    });

    // Write a few records past the last snapshot, then stop a backup without a
    // shutdown snapshot (simulating a crash with a WAL tail after its snapshot).
    let backup = (primary + 1) % 3;
    let mut expected_sum: u64 = (1..=20).sum();
    for i in 21..=25u64 {
        expected_sum += i;
        send_cmd(
            &nodes,
            b"k",
            Some(u128::from(i)),
            Command::Put {
                item: item_key(i),
                value: u64_val(i),
            },
        );
    }
    nodes[backup].take().unwrap().shutdown();

    // Commit more records while the backup is down.
    let mut tail_lsn = Lsn::ZERO;
    for i in 26..=30u64 {
        expected_sum += i;
        tail_lsn = send_cmd(
            &nodes,
            b"k",
            Some(u128::from(i)),
            Command::Put {
                item: item_key(i),
                value: u64_val(i),
            },
        )
        .1;
    }

    // Restart the backup on the same disk; its reader immediately starts at
    // its restored snapshot position (> 0), then catches up through the tail.
    net.restart(backup);
    let restarted = start_node(
        &disks[backup],
        1,
        group_cfg(backup as u16, 3, false, quick),
        net.links(backup as u16),
        no_shutdown_snap,
    )
    .unwrap();
    let initial_view = restarted.handle().reader(0).unwrap().view().unwrap();
    assert!(
        initial_view.position().0 > 0,
        "restarted reader should be seeded from snapshot, got {}",
        initial_view.position()
    );
    drop(initial_view);
    nodes[backup] = Some(restarted);

    let caught = nodes[backup]
        .as_ref()
        .unwrap()
        .handle()
        .reader(0)
        .unwrap()
        .wait(tail_lsn, PATIENCE)
        .unwrap();
    let mut buf = Vec::new();
    assert!(caught.get(ITEMS, &item_key(30), &mut buf).unwrap());
    assert_eq!(number(&buf), 30);
    drop(caught);

    // Promote the restarted node and confirm a range Sum sees all 30 items.
    elect(&nodes, &net, backup);
    let (at, _, sum) = send_cmd(
        &nodes,
        b"k",
        Some(100),
        Command::Sum {
            from: item_key(1),
            to: item_key(40),
            tag: b"sum".to_vec(),
        },
    );
    assert_eq!((at, sum), (backup, expected_sum));

    // Full 3-node restart: stop all nodes, reopen on the same disks, verify state.
    shutdown_all(nodes);
    let net2 = Net::new(3);
    let nodes2: Vec<Option<Runtime<Shelf>>> = (0..3u16)
        .map(|me| {
            Some(
                start_node(
                    &disks[usize::from(me)],
                    1,
                    group_cfg(me, 3, false, quick),
                    net2.links(me),
                    often,
                )
                .unwrap(),
            )
        })
        .collect();
    assert_eq!(
        send_cmd(
            &nodes2,
            b"k",
            Some(101),
            Command::Sum {
                from: item_key(1),
                to: item_key(40),
                tag: b"sum2".to_vec(),
            },
        )
        .2,
        expected_sum
    );
    shutdown_all(nodes2);
}

#[test]
fn snapshot_install_advances_standby_and_readers_after_disk_loss() {
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    let mut nodes: Vec<Option<Runtime<Shelf>>> = (0..3u16)
        .map(|me| {
            Some(
                start_node(
                    &disks[usize::from(me)],
                    1,
                    group_cfg(me, 3, true, small_log),
                    net.links(me),
                    often,
                )
                .unwrap(),
            )
        })
        .collect();

    let mut primary = 0;
    let mut total_count = 0i128;
    for i in 1..=30u64 {
        primary = send_cmd(
            &nodes,
            b"k",
            Some(u128::from(i)),
            Command::Put {
                item: item_key(i),
                value: u64_val(i),
            },
        )
        .0;
    }

    // Stop one backup and discard its disk while the remaining two advance and
    // release the front of their logs past multiple snapshots.
    let lost = (primary + 1) % 3;
    nodes[lost].take().unwrap().shutdown();
    for i in 31..=90u64 {
        send_cmd(
            &nodes,
            b"k",
            Some(u128::from(i)),
            Command::Put {
                item: item_key(i),
                value: u64_val(i),
            },
        );
    }
    send_cmd(
        &nodes,
        b"k",
        Some(200),
        Command::Clear {
            from: item_key(1),
            to: item_key(51),
        },
    );
    send_cmd(
        &nodes,
        b"k",
        Some(201),
        Command::Add {
            counter: b"c".to_vec(),
            n: 1234,
        },
    );
    total_count += 1234;
    let (_, snap_min, _) = send_cmd(
        &nodes,
        b"k",
        Some(202),
        Command::Copy {
            item: item_key(88),
            tag: b"t88".to_vec(),
        },
    );
    // Keep pushing until the surviving replicas release past position 1.
    let mut next_idem = 300u128;
    let survivors: Vec<usize> = (0..3).filter(|&i| i != lost).collect();
    wait_until("survivors release front of log", || {
        let released = survivors
            .iter()
            .all(|&i| replica_batches(&disks[i]).first().copied().unwrap_or(1) > 1);
        if !released {
            next_idem += 1;
            send_cmd(
                &nodes,
                b"k",
                Some(next_idem),
                Command::Add {
                    counter: b"c".to_vec(),
                    n: 1,
                },
            );
            total_count += 1;
        }
        released
    });

    // Restart the node on a blank disk with a 60s publish_gap: its reader MUST
    // still advance immediately once the peer snapshot is installed, even
    // without waiting 60s or needing another publish cycle.
    let fresh = disk();
    net.restart(lost);
    nodes[lost] = Some(
        start_node(
            &fresh,
            1,
            group_cfg(lost as u16, 3, false, small_log),
            net.links(lost as u16),
            |cfg| {
                often(cfg);
                cfg.publish_gap = Duration::from_secs(60);
                cfg.publish_floor = Duration::from_millis(1);
            },
        )
        .unwrap(),
    );

    let lost_reader = nodes[lost].as_ref().unwrap().handle().reader(0).unwrap();
    let view = lost_reader
        .wait(snap_min, SETTLE)
        .expect("reader advances after peer snapshot install");
    let mut buf = Vec::new();
    assert!(!view.get(ITEMS, &item_key(10), &mut buf).unwrap());
    assert!(view.get(ITEMS, &item_key(88), &mut buf).unwrap());
    assert_eq!(number(&buf), 88);
    assert!(view.get(TAGS, b"t88", &mut buf).unwrap());
    assert_eq!(number(&buf), 88);
    let mut lanes = [0i128; 1];
    assert!(view.count(COUNTS, b"c", &mut lanes).unwrap());
    assert!(lanes[0] >= 1234);
    drop(view);

    // Promote the recovered node and verify full consistency via range Sum.
    elect(&nodes, &net, lost);
    let expected_sum: u64 = (51..=90).sum();
    let (at, _, sum) = send_cmd(
        &nodes,
        b"k",
        Some(900),
        Command::Sum {
            from: item_key(1),
            to: item_key(100),
            tag: b"post-snap".to_vec(),
        },
    );
    assert_eq!((at, sum), (lost, expected_sum));
    assert_eq!(
        send_query(&nodes, b"k", Query::Count(b"c".to_vec())).2,
        Answer::Count(total_count)
    );
    wait_until("recovered node reports healthy", || {
        nodes[lost].as_ref().unwrap().health().is_ok()
    });

    shutdown_all(nodes);
    assert!(
        superblock_base(&fresh).0 > 0,
        "recovered node must have installed a peer snapshot"
    );
}

#[test]
fn snapshot_install_on_live_backup_keeps_consistent_views_and_enforces_budget() {
    for tight_budget in [false, true] {
        let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
        let net = Net::new(3);
        let nodes: Vec<Option<Runtime<Shelf>>> = (0..3u16)
            .map(|me| {
                Some(
                    start_node(
                        &disks[usize::from(me)],
                        1,
                        group_cfg(me, 3, true, small_log),
                        net.links(me),
                        |cfg| {
                            often(cfg);
                            cfg.readers.view_hold = Duration::from_secs(60);
                            cfg.readers.view_check = Duration::from_millis(5);
                            if tight_budget {
                                cfg.readers.view_bytes = 1024;
                            } else {
                                cfg.readers.view_bytes = 64 << 20;
                            }
                        },
                    )
                    .unwrap(),
                )
            })
            .collect();

        // Write 16 records large enough to exceed the 1 KiB tight budget.
        let mut primary = 0;
        let mut before_lsn = Lsn::ZERO;
        for i in 1..=16u64 {
            let (at, lsn, _) = send_cmd(
                &nodes,
                b"k",
                Some(u128::from(i)),
                Command::Put {
                    item: item_key(i),
                    value: vec![i as u8; 512],
                },
            );
            primary = at;
            before_lsn = lsn;
        }
        let backup = (primary + 1) % 3;
        let backup_reader = nodes[backup].as_ref().unwrap().handle().reader(0).unwrap();
        let old_view = backup_reader
            .wait(before_lsn, PATIENCE)
            .expect("backup reader sees initial batch");
        assert!(old_view.position() >= before_lsn);

        // Isolate the live backup while it keeps `old_view` open, advance the
        // other two replicas, and overwrite key 1 so pre- and post-snapshot
        // states differ.
        net.cut(backup, true);
        let mut next_idem = 100u128;
        let (_, overwrite_lsn, _) = send_cmd(
            &nodes,
            b"k",
            Some(next_idem),
            Command::Put {
                item: item_key(1),
                value: vec![0xEE; 512],
            },
        );
        let mut last_lsn = overwrite_lsn;
        let survivors: Vec<usize> = (0..3).filter(|&i| i != backup).collect();
        wait_until("survivors release past backup next position", || {
            let released = survivors.iter().all(|&i| {
                replica_batches(&disks[i]).first().copied().unwrap_or(1) > overwrite_lsn.0 + 1
            });
            if !released {
                next_idem += 1;
                let (_, lsn, _) = send_cmd(
                    &nodes,
                    b"k",
                    Some(next_idem),
                    Command::Put {
                        item: item_key(100 + (next_idem as u64 % 24)),
                        value: vec![0xAA; 256],
                    },
                );
                last_lsn = lsn;
            }
            released
        });

        // Heal the live backup; it must catch up via snapshot installation.
        net.cut(backup, false);
        let new_view = backup_reader
            .wait(last_lsn, SETTLE)
            .expect("live backup reader advances past installed snapshot");
        let mut buf = Vec::new();
        assert!(new_view.get(ITEMS, &item_key(1), &mut buf).unwrap());
        assert_eq!(buf, vec![0xEE; 512]);
        drop(new_view);

        if tight_budget {
            // Reusing the standby's store across snapshot install lets the
            // exact reader ledger charge the old trees and revoke `old_view`
            // by budget.
            wait_until("pre-snapshot view revoked by budget", || {
                matches!(
                    old_view.get(ITEMS, &item_key(1), &mut buf),
                    Err(ReadError::Expired(exp)) if exp.reason == ExpiredReason::Budget
                )
            });
        } else {
            // Within budget, `old_view` remains readable with the exact
            // pre-snapshot committed state.
            assert!(old_view.get(ITEMS, &item_key(1), &mut buf).unwrap());
            assert_eq!(buf, vec![1u8; 512]);
        }
        drop(old_view);
        assert!(nodes[backup].as_ref().unwrap().health().is_ok());
        shutdown_all(nodes);
        assert!(
            superblock_base(&disks[backup]).0 > before_lsn.0,
            "live backup must have installed a peer snapshot (tight={tight_budget})"
        );
    }
}

fn quick_large_batch(c: &mut ReplicaConfig) {
    quick(c);
    c.max_batch_bytes = 4 << 20;
}

#[test]
fn a_limit_breach_in_a_group_rebuilds_from_standby_without_leaving_its_view_and_shows_in_health() {
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    let nodes: Vec<Option<Runtime<Shelf>>> = (0..3u16)
        .map(|me| {
            Some(
                start_node(
                    &disks[usize::from(me)],
                    1,
                    group_cfg(me, 3, true, quick_large_batch),
                    net.links(me),
                    |cfg| {
                        compact_tables(cfg);
                        cfg.engine.max_batch_bytes = 4 << 20;
                        cfg.publish_gap = Duration::from_secs(60);
                        cfg.publish_floor = Duration::from_millis(1);
                    },
                )
                .unwrap(),
            )
        })
        .collect();

    let mut primary = 0;
    for i in 0..8u64 {
        primary = send_cmd(
            &nodes,
            b"k",
            Some(u128::from(i + 1)),
            Command::Bump { item: item_key(i) },
        )
        .0;
    }
    let rt = nodes[primary].as_ref().unwrap();
    let handle = rt.handle();
    let origin = Origin::new(b"k".as_slice(), SmallBytes::new(), b"acme".as_slice());
    let oversize = Command::Put {
        item: b"big".to_vec(),
        value: vec![7; limits::VALUE_BYTES + 1],
    };
    match answered(handle.command_from(origin.clone(), None, oversize.clone())) {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::TooLarge, "{r:?}"),
        other => panic!("oversize put must be refused TooLarge, got {other:?}"),
    }

    // Wait for the primary to rebuild from its standby (staying primary, with
    // no panic from a duplicate copy request) and read pre-breach keys back.
    for i in 0..8u64 {
        let deadline = Instant::now() + PATIENCE;
        loop {
            match answered(handle.command("k", Command::Bump { item: item_key(i) })) {
                Outcome::Accepted { reply, .. } => {
                    assert_eq!(reply, 1, "item {i} must preserve pre-breach bump");
                    break;
                }
                Outcome::Refused(r) if r.code == RefusalCode::Overloaded => {
                    assert!(!r.detail.contains("load_wait_ms"), "{r:?}");
                    assert!(Instant::now() < deadline, "primary never rebuilt");
                    thread::sleep(Duration::from_millis(2));
                }
                other => panic!("unexpected outcome after breach: {other:?}"),
            }
        }
    }
    // Range load right after rebuild (with 60s publish_gap) succeeds too.
    match answered(handle.command(
        "k",
        Command::Sum {
            from: item_key(0),
            to: item_key(8),
            tag: b"post-breach".to_vec(),
        },
    )) {
        Outcome::Accepted { reply, .. } => assert_eq!(reply, 16),
        other => panic!("range sum after rebuild failed: {other:?}"),
    }
    let stats = answered(handle.stats(0)).unwrap();
    assert_eq!(
        (stats.limit_breaches, stats.limit_rebuilds),
        (1, 1),
        "{stats:?}"
    );

    // The exact repeat is refused from the breach ring without a second rebuild.
    match answered(handle.command_from(origin.clone(), None, oversize.clone())) {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::TooLarge, "{r:?}"),
        other => panic!("repeat oversize put must be refused TooLarge, got {other:?}"),
    }
    let stats = answered(handle.stats(0)).unwrap();
    assert_eq!(stats.limit_rebuilds, 1, "{stats:?}");

    // A second distinct breach inside the 60s window rebuilds State only.
    let oversize2 = Command::Put {
        item: b"big-2".to_vec(),
        value: vec![9; limits::VALUE_BYTES + 1],
    };
    match answered(handle.command_from(origin.clone(), None, oversize2)) {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::TooLarge, "{r:?}"),
        other => panic!("second oversize put must be refused TooLarge, got {other:?}"),
    }
    wait_until("second breach rebuild finishes and shows in health", || {
        let _ = answered(handle.command(
            "k",
            Command::Put {
                item: b"ok".to_vec(),
                value: u64_val(1),
            },
        ));
        let h = rt.health();
        h.windows
            .first()
            .is_some_and(|w| w.breaches == vec![(b"acme".to_vec(), 2)])
    });
    let health = rt.health();
    assert!(
        health.is_ok(),
        "a breach alone leaves the replica healthy: {health:?}"
    );

    // Fail over away and back: breach memory survives across engines on the
    // same replica, so the original breaking command is still refused from its
    // ring without rebuilding.
    let other = (primary + 1) % 3;
    elect(&nodes, &net, other);
    elect(&nodes, &net, primary);
    match answered(handle.command_from(origin, None, oversize)) {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::TooLarge, "{r:?}"),
        other => panic!("repeat after re-promotion must be refused TooLarge, got {other:?}"),
    }
    assert_eq!(answered(handle.stats(0)).unwrap().limit_rebuilds, 0);
    shutdown_all(nodes);
}

/// An application declaring a table whose `snapshot` returns false.
struct NoSnapTables(Vec<TableSpec>);

impl App for NoSnapTables {
    type Command = ();
    type Query = ();
    type Fact = ();
    type Reply = ();
    type Answer = ();
    type Rejection = ();
    type State = ();

    fn init(&self, _partition: PartitionId) {}

    fn decide(
        &self,
        _state: &(),
        _command: &(),
        _ctx: &DecideCtx<'_>,
        _facts: &mut Vec<()>,
    ) -> Result<(), ()> {
        Ok(())
    }

    fn apply(&self, _state: &mut (), _fact: &(), _ctx: &mut ApplyCtx<'_>) {}

    fn query(&self, _state: &(), _query: &(), _ctx: &QueryCtx<'_>) {}

    fn encode_fact(&self, _fact: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_fact(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }

    fn tables(&self) -> &[TableSpec] {
        &self.0
    }
}

#[test]
fn a_tables_app_without_snapshots_stops_cleanly_on_promotion() {
    let d = disk();
    let net = Net::new(1);
    let app = NoSnapTables(vec![TableSpec::records(TableId(1), "items")]);
    let rt = Runtime::builder(app)
        .partitions(1)
        .configure(compact_tables)
        .storage(DirStorage::new(d.dir("node")))
        .group(group_cfg(0, 1, true, quick), net.links(0))
        .start()
        .expect("single-node group starts before first promotion");
    wait_until("replica stops when standby cannot be copied", || {
        !rt.health().stopped.is_empty()
    });
    let (_, why) = &rt.health().stopped[0];
    assert!(
        why.contains("snapshot"),
        "expected stop reason naming snapshots, got: {why}"
    );
    match answered(rt.handle().command("k", ())) {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::Stopped, "{r:?}"),
        other => panic!("expected Stopped refusal, got {other:?}"),
    }
    rt.shutdown();
}
