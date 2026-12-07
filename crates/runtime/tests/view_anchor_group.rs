//! Replication-group backup log anchor and batch-cap tests:
//! `SegmentReader::anchor`, `BatchReader::anchor`, `Bounded<SegmentReader>::anchor`,
//! online backup anchors matching offline backups in a 3-node group, released-batch
//! backups refused for a peer by name, and dropping a backup pin at
//! `max_batches - 2 * snapshot_every` before the primary refuses appends.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Call, DirStorage, GroupConfig, Inbound, Outcome, PeerLinks, ReplicaConfig, Runtime,
    RuntimeConfig,
};
use zr_cluster::{Bounded, DiskDone, DiskOp, ReadPoint};
use zr_core::{
    IdemKey, LogReader, Lsn, Projection, Records, RefusalCode, RoutingSeed, Timestamp, ViewBatch,
};
use zr_io::{Dir, Faults, SimClock, SimDisk};
use zr_store::batches::{BatchReader, BatchStore};
use zr_store::segments::{SegmentStore, Shape};
use zr_store::{DiskViewConfig, DiskViewHandle, DiskViewStore, LogAnchor, StaticLogOracle};
use zr_testkit::ledger::{Balance, Command, Fact, Ledger};
use zr_wal::batch::{encode_batch, encode_marked_batch};
use zr_wal::{LogSecret, SuperblockState};

const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([11; 16]);
const CLUSTER_ID: u64 = 7;
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(25);
const SETTLE: Duration = Duration::from_secs(60);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn sim_disk(seed: u64) -> SimDisk {
    let disk = SimDisk::new(seed, SimClock::new(1_700_000_000_000_000_000));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn view_cfg(seed: u64, projection: &str) -> DiskViewConfig {
    DiskViewConfig {
        partition: 0,
        projection: projection.to_string(),
        app_version: "1".to_string(),
        cluster: CLUSTER_ID,
        reads_only_through_step: true,
        journal_secret: seed ^ 0x6772_6f75_7076_6965,
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: 19 * 4096,
        scan_page_bytes: 256,
        table_bytes: 1 << 10,
        block_bytes: 4096,
        run_bytes: 16 << 10,
        filter_bits: 10,
        filter_key: *b"group-view-filt!",
        level0_runs: 2,
        level_ratio: 2,
        l0_stop: 8,
        step_bytes: 4096,
        cache_bytes: 64 << 10,
        open_files: 8,
        ..DiskViewConfig::default()
    }
}

enum Node {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

struct Net {
    nodes: Mutex<Vec<Node>>,
}

impl Net {
    fn new(n: usize) -> Arc<Net> {
        Arc::new(Net {
            nodes: Mutex::new((0..n).map(|_| Node::Waiting(VecDeque::new())).collect()),
        })
    }

    fn links(self: &Arc<Net>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(NetLinks {
            me,
            net: Arc::clone(self),
        })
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

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
    c.catch_up_room = Some(0);
}

fn quick_small_log(c: &mut ReplicaConfig) {
    quick(c);
    c.pipeline = 4;
    c.max_batches = 24;
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("no answer within {PATIENCE:?}"))
}

fn deposit_strict(
    nodes: &[Runtime<Ledger>],
    key: &str,
    idem: u128,
    amount: u64,
    allow_overload: bool,
) -> (usize, Lsn, u64) {
    let deadline = Instant::now() + SETTLE;
    let mut at = 0usize;
    loop {
        assert!(Instant::now() < deadline, "no primary accepted deposit");
        let outcome = answered(nodes[at].handle().command_once(
            key,
            IdemKey(idem),
            Command::Deposit(amount),
        ));
        match outcome {
            Outcome::Accepted {
                position,
                reply: Balance(bal),
                ..
            } => return (at, position.lsn, bal),
            Outcome::Refused(refusal) => match refusal.code {
                RefusalCode::NotLeader => match refusal.leader {
                    Some(leader) if usize::from(leader) != at => at = usize::from(leader),
                    _ => {
                        at = (at + 1) % nodes.len();
                        std::thread::sleep(Duration::from_millis(2));
                    }
                },
                RefusalCode::Overloaded
                    if allow_overload
                        || refusal.detail == "the primary is still taking over the partition" =>
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
                other => panic!("unexpected refusal {other:?}: {refusal:?}"),
            },
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
}

struct Accounts;

impl Projection<Ledger> for Accounts {
    fn name(&self) -> &str {
        "accounts"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        if let Fact::Deposited(n) = fact {
            let acct = String::from_utf8_lossy(key);
            out.put(format!("last/{acct}"), format!("{lsn} +{n}"));
        }
    }
}

struct AliceOnly;

impl Projection<Ledger> for AliceOnly {
    fn name(&self) -> &str {
        "alice_only"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        if key == b"alice"
            && let Fact::Deposited(n) = fact
        {
            out.put("alice", format!("{lsn} +{n}"));
        }
    }
}

fn snapshot_dir_bytes(dir: &dyn Dir) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for name in dir.list().expect("list dir") {
        let file = dir.open(&name).expect("open file");
        let len = usize::try_from(file.len().expect("len")).expect("len fits usize");
        let mut buf = vec![0u8; len];
        let mut off = 0;
        while off < len {
            let n = file.read_at(off as u64, &mut buf[off..]).expect("read_at");
            if n == 0 {
                break;
            }
            off += n;
        }
        buf.truncate(off);
        out.insert(name, buf);
    }
    out
}

#[test]
fn segment_reader_and_batch_reader_anchors_match_writer_hashes() {
    let disk = sim_disk(101);
    let shape = Shape::new(4096, 16, LogSecret::new(0x1234_5678_9abc_def0), CLUSTER_ID).unwrap();
    SegmentStore::format(&*disk.dir("slog"), disk.dir("smeta"), CLUSTER_ID, 0).unwrap();
    let (mut seg_store, _, _) =
        SegmentStore::boot(disk.dir("slog"), disk.dir("smeta"), shape).unwrap();

    BatchStore::format(&*disk.dir("blog"), disk.dir("bmeta"), CLUSTER_ID, 0).unwrap();
    let (mut batch_store, _, _) = BatchStore::boot(disk.dir("blog"), disk.dir("bmeta")).unwrap();

    // Batch 1: 2 ordinary records at LSN 1..=2.
    let mut r1 = Records::new();
    r1.push(b"one");
    r1.push(b"two");
    let mut f1 = Vec::new();
    let h1 = encode_batch(&mut f1, Lsn(1), 1, 0, &r1);
    let a1 = LogAnchor {
        first: Lsn(1),
        count: 2,
        chain_hash: h1,
    };

    // Batch 2: 3 ordinary records at LSN 3..=5.
    let mut r2 = Records::new();
    r2.push(b"three");
    r2.push(b"four");
    r2.push(b"five");
    let mut f2 = Vec::new();
    let h2 = encode_batch(&mut f2, Lsn(3), 1, h1, &r2);
    let a2 = LogAnchor {
        first: Lsn(3),
        count: 3,
        chain_hash: h2,
    };

    // Batch 3: single-record group-marked batch at LSN 6 (BATCH_FLAG_GROUP).
    let mut f3 = Vec::new();
    let h3 = encode_marked_batch(&mut f3, Lsn(6), 2, h2, b"membership-entry");
    let a3 = LogAnchor {
        first: Lsn(6),
        count: 1,
        chain_hash: h3,
    };

    // Batch 4: 1 ordinary record at LSN 7 chained after the marked batch.
    let mut r4 = Records::new();
    r4.push(b"seven");
    let mut f4 = Vec::new();
    let h4 = encode_batch(&mut f4, Lsn(7), 2, h3, &r4);
    let a4 = LogAnchor {
        first: Lsn(7),
        count: 1,
        chain_hash: h4,
    };

    for (first, frame) in [(1, f1), (3, f2), (6, f3), (7, f4)] {
        let bytes = Bytes::from(frame);
        assert_eq!(
            seg_store.run(DiskOp::Append {
                first,
                frame: bytes.clone(),
            }),
            DiskDone::Done
        );
        assert_eq!(
            batch_store.run(DiskOp::Append {
                first,
                frame: bytes,
            }),
            DiskDone::Done
        );
    }

    let mut seg_reader = seg_store.reader();
    let mut batch_reader = BatchReader::new(disk.dir("blog"));
    for reader in [
        &mut seg_reader as &mut dyn LogReader,
        &mut batch_reader as &mut dyn LogReader,
    ] {
        assert_eq!(reader.anchor(Lsn::ZERO).unwrap(), None);
        assert_eq!(reader.anchor(Lsn(1)).unwrap(), Some(a1));
        assert_eq!(reader.anchor(Lsn(2)).unwrap(), Some(a1));
        assert_eq!(reader.anchor(Lsn(3)).unwrap(), Some(a2));
        assert_eq!(reader.anchor(Lsn(4)).unwrap(), Some(a2));
        assert_eq!(reader.anchor(Lsn(5)).unwrap(), Some(a2));
        assert_eq!(reader.anchor(Lsn(6)).unwrap(), Some(a3));
        assert_eq!(reader.anchor(Lsn(7)).unwrap(), Some(a4));
        assert_eq!(reader.anchor(Lsn(8)).unwrap(), None);

        // Sequential reads continue intact after anchor lookups.
        let mut seen = Vec::new();
        let next = reader
            .read(Lsn(1), 16, &mut |lsn, _| {
                seen.push(lsn.0);
                Ok(())
            })
            .unwrap();
        assert_eq!(next, Lsn(8));
        assert_eq!(seen, vec![1, 2, 3, 4, 5, 6, 7]);
    }

    // Bounded over SegmentReader exposes anchors up to read point only.
    let point = ReadPoint::new();
    let mut bounded = Bounded::new(Box::new(seg_store.reader()), point.clone());
    point.set(Lsn(5));
    assert_eq!(bounded.anchor(Lsn(2)).unwrap(), Some(a1));
    assert_eq!(bounded.anchor(Lsn(5)).unwrap(), Some(a2));
    assert_eq!(bounded.anchor(Lsn(6)).unwrap(), None);
    assert_eq!(bounded.anchor(Lsn(7)).unwrap(), None);
    point.set(Lsn(7));
    assert_eq!(bounded.anchor(Lsn(6)).unwrap(), Some(a3));
    assert_eq!(bounded.anchor(Lsn(7)).unwrap(), Some(a4));

    // Releasing batches 1..=2 makes anchor(1) and anchor(2) return Ok(None) while
    // later batches stay anchored.
    let sb = SuperblockState {
        cluster_id: CLUSTER_ID,
        view: 2,
        voted_view: 2,
        commit_lsn: Lsn(7),
        commit_chain_hash: h4,
        base: Lsn(2),
        base_chain_hash: h1,
        ..SuperblockState::default()
    };
    assert_eq!(seg_store.run(DiskOp::Superblock(sb)), DiskDone::Done);
    assert_eq!(seg_store.run(DiskOp::Release { upto: 2 }), DiskDone::Done);
    assert_eq!(batch_store.run(DiskOp::Superblock(sb)), DiskDone::Done);
    assert_eq!(batch_store.run(DiskOp::Release { upto: 2 }), DiskDone::Done);
    point.set_first(Lsn(3));

    assert_eq!(seg_reader.anchor(Lsn(1)).unwrap(), None);
    assert_eq!(seg_reader.anchor(Lsn(2)).unwrap(), None);
    assert_eq!(seg_reader.anchor(Lsn(3)).unwrap(), Some(a2));
    assert_eq!(batch_reader.anchor(Lsn(1)).unwrap(), None);
    assert_eq!(batch_reader.anchor(Lsn(2)).unwrap(), None);
    assert_eq!(batch_reader.anchor(Lsn(3)).unwrap(), Some(a2));
    assert_eq!(bounded.anchor(Lsn(2)).unwrap(), None);
    assert_eq!(bounded.anchor(Lsn(3)).unwrap(), Some(a2));
}

#[test]
fn group_online_backup_carries_anchor_and_released_batch_refused_for_peer() {
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3u64).map(|i| sim_disk(200 + i)).collect();
    let acc_handles: Vec<Arc<Mutex<Option<DiskViewHandle>>>> =
        (0..3).map(|_| Arc::new(Mutex::new(None))).collect();
    let alice_handles: Vec<Arc<Mutex<Option<DiskViewHandle>>>> =
        (0..3).map(|_| Arc::new(Mutex::new(None))).collect();

    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let idx = usize::from(me);
            let mut gcfg = GroupConfig::new(CLUSTER_ID, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = quick;
            let acc_dir = disks[idx].dir("view_acc");
            let alice_dir = disks[idx].dir("view_alice");
            let acc_cfg = view_cfg(300 + u64::from(me), "accounts");
            let alice_cfg = view_cfg(400 + u64::from(me), "alice_only");
            let h_acc = Arc::clone(&acc_handles[idx]);
            let h_alice = Arc::clone(&alice_handles[idx]);
            Runtime::builder(Ledger)
                .partitions(1)
                .configure(|c: &mut RuntimeConfig| {
                    c.snapshot_every = 4;
                    c.follower_idle = Duration::from_millis(1);
                    c.scrub_rate = 0;
                    // Disable pinning so batch 1 can be released for the released-anchor check.
                    c.view_pin_bytes = 0;
                })
                .storage(DirStorage::new(disks[idx].dir("node")))
                .view(move |_| {
                    let store = DiskViewStore::open_runs(acc_dir.clone(), acc_cfg.clone())?;
                    *lock(&h_acc) = Some(store.handle());
                    Ok((Box::new(Accounts), Box::new(store)))
                })
                .view(move |_| {
                    let store = DiskViewStore::open_runs(alice_dir.clone(), alice_cfg.clone())?;
                    *lock(&h_alice) = Some(store.handle());
                    Ok((Box::new(AliceOnly), Box::new(store)))
                })
                .group(gcfg, net.links(me))
                .start()
                .expect("start group replica")
        })
        .collect();

    // LSN 1 is for alice; wait for alice_only to commit LSN 1 alone before appending
    // bob-only deposits so ViewFollower does not batch LSN 1 with later commits.
    let v0_acc = nodes[0].handle().view("accounts").unwrap();
    let v0_alice = nodes[0].handle().view("alice_only").unwrap();
    let v1_acc = nodes[1].handle().view("accounts").unwrap();
    let (_, first_lsn, _) = deposit_strict(&nodes, "alice", 1, 10, true);
    assert_eq!(first_lsn, Lsn(1));
    wait_for("node 0 alice_only commits Lsn(1)", || {
        v0_alice.checkpoint(0).unwrap() == Lsn(1)
    });

    // Advance with bob-only deposits so snapshots pass LSN 1 and release batch 1.
    let mut last = first_lsn;
    for idem in 2..=14u128 {
        let (_, lsn, _) = deposit_strict(&nodes, "bob", idem, idem as u64, true);
        last = lsn;
    }

    // Wait for node 0's views to settle and batch 1 file to be released.
    let log0_live = disks[0]
        .dir("node")
        .open_subdir("p0000")
        .unwrap()
        .expect("p0000")
        .open_subdir("replica")
        .unwrap()
        .expect("replica")
        .open_subdir("batches")
        .unwrap()
        .expect("batches");
    wait_for("replicas caught up and batch 1 released", || {
        v0_acc.checkpoint(0).unwrap() == last
            && v1_acc.checkpoint(0).unwrap() == last
            && v0_alice.checkpoint(0).unwrap() == Lsn(1)
            && !log0_live.exists("00000000000000000001.frame").unwrap()
    });

    // Online backup of accounts on node 0 at `last` carries the exact batch anchor.
    let h0_acc = lock(&acc_handles[0]).clone().expect("h0_acc");
    let online_acc = h0_acc.backup(0).expect("online accounts backup");
    assert_eq!(online_acc.position, last);
    let online_anchor = online_acc
        .anchor
        .expect("group online backup at tip must carry anchor");
    assert!(online_anchor.contains(last));

    // Online backup of alice_only at released LSN 1 carries anchor == None.
    let h0_alice = lock(&alice_handles[0]).clone().expect("h0_alice");
    let online_released = h0_alice.backup(0).expect("online released backup");
    assert_eq!(online_released.position, Lsn(1));
    assert_eq!(online_released.anchor, None);

    drop((v0_acc, v0_alice, v1_acc, h0_acc, h0_alice));
    for node in nodes {
        node.shutdown();
    }

    // Compare node 0's online anchor with an offline backup reading node 0's BatchReader
    // directly, and confirm node 1's log has the exact same anchor.
    let log0 = disks[0]
        .dir("node")
        .open_subdir("p0000")
        .unwrap()
        .expect("p0000")
        .open_subdir("replica")
        .unwrap()
        .expect("replica")
        .open_subdir("batches")
        .unwrap()
        .expect("batches");
    let log1 = disks[1]
        .dir("node")
        .open_subdir("p0000")
        .unwrap()
        .expect("p0000")
        .open_subdir("replica")
        .unwrap()
        .expect("replica")
        .open_subdir("batches")
        .unwrap()
        .expect("batches");
    let mut r0 = BatchReader::new(log0);
    let mut r1 = BatchReader::new(log1);
    assert_eq!(r0.anchor(Lsn(1)).unwrap(), None);
    let r0_tip = r0.anchor(last).unwrap().expect("r0 tip anchor");
    let r1_tip = r1.anchor(last).unwrap().expect("r1 tip anchor");
    assert_eq!(online_anchor, r0_tip);
    assert_eq!(online_anchor, r1_tip);

    let cfg0 = view_cfg(300, "accounts");
    let offline_acc = DiskViewStore::backup_offline(disks[0].dir("view_acc"), &cfg0, 0, |p| {
        r0.anchor(p).ok().flatten()
    })
    .expect("offline accounts backup");
    assert_eq!(offline_acc.anchor, online_acc.anchor);

    // Released-batch backup (anchor == None) is refused for peer node 1 by name.
    let rel_dir = disks[0]
        .dir("view_alice")
        .open_subdir(online_released.dir_name.as_deref().expect("dir_name"))
        .unwrap()
        .expect("released backup dir");
    let peer_alice_dir = disks[1].dir("view_alice");
    let cfg1_alice = view_cfg(401, "alice_only");
    let before_rel = snapshot_dir_bytes(&*peer_alice_dir);
    let oracle_rel = StaticLogOracle::new(Some(Lsn(2)), last);
    let err =
        DiskViewStore::restore_from_peer(&*peer_alice_dir, &*rel_dir, &cfg1_alice, &oracle_rel)
            .expect_err("peer restore of unanchored backup must be refused");
    assert!(
        err.to_string().contains("no chain hash"),
        "expected missing chain hash refusal, got: {err}"
    );
    assert_eq!(snapshot_dir_bytes(&*peer_alice_dir), before_rel);

    // Anchored peer backup with wrong chain hash is refused with zero directory mutation.
    let acc_bk_dir = disks[0]
        .dir("view_acc")
        .open_subdir(online_acc.dir_name.as_deref().expect("dir_name"))
        .unwrap()
        .expect("acc backup dir");
    let peer_acc_dir = disks[1].dir("view_acc");
    let cfg1_acc = view_cfg(301, "accounts");
    let before_bad = snapshot_dir_bytes(&*peer_acc_dir);
    let bad_anchor = LogAnchor {
        chain_hash: r1_tip.chain_hash ^ 0x55aa_55aa,
        ..r1_tip
    };
    let oracle_bad = StaticLogOracle::new(Some(last), last).with_anchor(last, bad_anchor);
    let err =
        DiskViewStore::restore_from_peer(&*peer_acc_dir, &*acc_bk_dir, &cfg1_acc, &oracle_bad)
            .expect_err("peer restore with mismatched anchor must be refused");
    assert!(
        err.to_string().contains("differs from this replica's log"),
        "expected mismatch refusal, got: {err}"
    );
    assert_eq!(snapshot_dir_bytes(&*peer_acc_dir), before_bad);

    // With the matching local anchor, peer restore succeeds.
    let oracle_ok = StaticLogOracle::new(Some(last), last).with_anchor(last, r1_tip);
    let report =
        DiskViewStore::restore_from_peer(&*peer_acc_dir, &*acc_bk_dir, &cfg1_acc, &oracle_ok)
            .expect("peer restore with matching anchor succeeds");
    assert_eq!(report.position, last);
}

#[test]
fn group_batch_cap_drops_view_pin_before_primary_refuses_appends() {
    // max_batches = 24, snapshot_every = 6 -> group pin batch cap = 24 - 12 = 12.
    // view_pin_bytes stays at 16 GiB so ONLY the replica batch cap drops the pin.
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3u64).map(|i| sim_disk(500 + i)).collect();
    let handles: Vec<Arc<Mutex<Option<DiskViewHandle>>>> =
        (0..3).map(|_| Arc::new(Mutex::new(None))).collect();

    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let idx = usize::from(me);
            let mut gcfg = GroupConfig::new(CLUSTER_ID, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = quick_small_log;
            let dir = disks[idx].dir("view_acc");
            let vcfg = view_cfg(600 + u64::from(me), "accounts");
            let slot = Arc::clone(&handles[idx]);
            Runtime::builder(Ledger)
                .partitions(1)
                .configure(|c: &mut RuntimeConfig| {
                    c.snapshot_every = 6;
                    c.follower_idle = Duration::from_millis(1);
                    c.scrub_rate = 0;
                    c.view_pin_bytes = 16 << 30;
                })
                .storage(DirStorage::new(disks[idx].dir("node")))
                .view(move |_| {
                    let store = DiskViewStore::open_runs(dir.clone(), vcfg.clone())?;
                    *lock(&slot) = Some(store.handle());
                    Ok((Box::new(Accounts), Box::new(store)))
                })
                .group(gcfg, net.links(me))
                .start()
                .expect("start group replica")
        })
        .collect();

    // Commit 3 single-record batches and pin all 3 replicas' views at P = 3.
    let mut last = Lsn::ZERO;
    for idem in 1..=3u128 {
        let (_, lsn, _) = deposit_strict(&nodes, "alice", idem, 1, false);
        last = lsn;
    }
    assert_eq!(last, Lsn(3));
    for (idx, node) in nodes.iter().enumerate() {
        let v = node.handle().view("accounts").unwrap();
        wait_for("replica view at P = 3", || {
            v.checkpoint(0).unwrap() == Lsn(3)
        });
        let vh = lock(&handles[idx]).clone().expect("view handle");
        let bk = vh.backup(idx as u64).expect("backup at P = 3");
        assert_eq!(bk.position, Lsn(3));
    }

    // Commit 30 more single-command batches (well past max_batches = 24), pausing
    // briefly every few batches so snapshots and follower pin checks keep pace.
    // Every single append must be accepted without `RefusalCode::Overloaded`.
    for idem in 4..=33u128 {
        let (_, lsn, _) = deposit_strict(&nodes, "bob", idem, 1, false);
        last = lsn;
        if idem.is_multiple_of(3) {
            for node in &nodes {
                let v = node.handle().view("accounts").unwrap();
                wait_for("views step past committed lsn", || {
                    v.checkpoint(0).unwrap() >= last
                });
            }
        }
    }

    for (idx, node) in nodes.iter().enumerate() {
        wait_for("replica drops backup pin at group batch cap", || {
            let h = node.health();
            h.view_pins_dropped >= 1
        });
        let h = node.health();
        assert!(h.is_ok(), "node {idx} dropped pin must stay healthy: {h:?}");
        assert!(
            h.view_pin_notes.iter().any(|(p, name, note)| {
                *p == 0
                    && name == "accounts"
                    && note.contains("backup at 3 no longer pins the log")
                    && note.contains("group pin cap")
            }),
            "node {idx} missing group pin cap health note: {:?}",
            h.view_pin_notes
        );
    }

    for node in nodes {
        node.shutdown();
    }
}
