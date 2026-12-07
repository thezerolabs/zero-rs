//! Integration tests for segment-backed replica logs in `zero-rs-runtime`.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Call, DirStorage, GroupConfig, GroupStats, Inbound, Outcome, PeerLinks, ReplicaConfig, Runtime,
    RuntimeConfig, RuntimeError,
};
use zr_cluster::{AreaMark, Body, GroupArea, GroupRecord, Member, MemberRole, Members, Message};
use zr_core::{IdemKey, RefusalCode, RoutingSeed};
use zr_io::{Faults, SimClock, SimDisk};
use zr_store::batches::batch_of;
use zr_store::segments::{SegmentStore, Shape, pool_of, segment_of};
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};
use zr_wal::LogSecret;

const CLUSTER_ID: u64 = 0x5e6a_0001;
const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([19; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(20);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

fn steady_election(c: &mut ReplicaConfig) {
    c.heartbeat = 25 * MS;
    c.election_timeout = 2_000 * MS;
    c.request_timeout = 50 * MS;
    // Disable the 10 ms background scrub read so periodic `DiskOp::Read` ops
    // do not interleave with the deterministic append-grouping burst under load.
    c.scrub_interval = 0;
}

enum Node {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

struct Net {
    nodes: Mutex<Vec<Node>>,
    cut: Mutex<Vec<bool>>,
    record_prepare_ok: AtomicBool,
    prepare_oks: Mutex<Vec<Vec<u64>>>,
    committed_to: Mutex<Vec<u64>>,
    prepares_to: Mutex<Vec<u64>>,
}

impl Net {
    fn new(n: usize) -> Arc<Net> {
        Arc::new(Net {
            nodes: Mutex::new((0..n).map(|_| Node::Waiting(VecDeque::new())).collect()),
            cut: Mutex::new(vec![false; n]),
            record_prepare_ok: AtomicBool::new(false),
            prepare_oks: Mutex::new(vec![Vec::new(); n]),
            committed_to: Mutex::new(vec![0; n]),
            prepares_to: Mutex::new(vec![0; n]),
        })
    }

    fn record_prepare_oks(&self) {
        self.record_prepare_ok.store(true, Ordering::SeqCst);
    }

    fn prepare_oks_from(&self, node: usize) -> Vec<u64> {
        lock(&self.prepare_oks)[node].clone()
    }

    fn commit_seen_by(&self, node: usize) -> u64 {
        lock(&self.committed_to)[node]
    }

    fn prepares_sent_to(&self, node: usize) -> u64 {
        lock(&self.prepares_to)[node]
    }

    fn links(self: &Arc<Net>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(NetLinks {
            me,
            net: self.clone(),
        })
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
        if self.net.record_prepare_ok.load(Ordering::SeqCst)
            && let Ok(decoded) = Message::decode_at(version, &message)
        {
            match decoded.body {
                Body::PrepareOk { head, .. } => {
                    lock(&self.net.prepare_oks)[usize::from(self.me)].push(head);
                }
                Body::Prepare { .. } => {
                    let mut count = lock(&self.net.prepares_to);
                    if let Some(slot) = count.get_mut(usize::from(to)) {
                        *slot += 1;
                    }
                }
                Body::Commit { commit, .. } => {
                    let mut seen = lock(&self.net.committed_to);
                    if let Some(slot) = seen.get_mut(usize::from(to)) {
                        *slot = (*slot).max(commit);
                    }
                }
                _ => {}
            }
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

fn sim_disk(seed: u64) -> SimDisk {
    let disk = SimDisk::new(seed, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn start_node(
    disk: &SimDisk,
    group: GroupConfig,
    links: Arc<dyn PeerLinks>,
    configure: impl FnOnce(&mut RuntimeConfig),
) -> Result<Runtime<Ledger>, RuntimeError> {
    Runtime::builder(Ledger)
        .partitions(1)
        .configure(configure)
        .storage(DirStorage::new(disk.dir("node")))
        .group(group, links)
        .start()
}

fn replica_dir(disk: &SimDisk, name: &str) -> Arc<dyn zr_io::Dir> {
    disk.dir("node")
        .subdir("p0000")
        .and_then(|p| p.subdir("replica"))
        .and_then(|r| r.subdir(name))
        .expect("replica subdirectory")
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("no answer within {PATIENCE:?}"))
}

fn ask(
    nodes: &[Option<Runtime<Ledger>>],
    mut call: impl FnMut(&Runtime<Ledger>) -> Outcome<Ledger>,
) -> (usize, Outcome<Ledger>) {
    let deadline = Instant::now() + PATIENCE;
    let mut at = 0usize;
    loop {
        assert!(Instant::now() < deadline, "group did not answer in time");
        let Some(node) = nodes[at].as_ref() else {
            at = (at + 1) % nodes.len();
            continue;
        };
        let outcome = call(node);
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

fn deposit(nodes: &[Option<Runtime<Ledger>>], key: &str, idem: u128, amount: u64) -> (usize, u64) {
    let (at, outcome) = ask(nodes, |node| {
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
        other => panic!("expected deposit accepted, got {other:?}"),
    }
}

fn balance(nodes: &[Option<Runtime<Ledger>>], key: &str) -> (usize, u64) {
    let (at, outcome) = ask(nodes, |node| {
        answered(node.handle().query(key, Query::Balance))
    });
    match outcome {
        Outcome::Answer {
            answer: Answer(balance),
            ..
        } => (at, balance),
        other => panic!("expected balance answer, got {other:?}"),
    }
}

fn group_stats(node: &Runtime<Ledger>) -> GroupStats {
    *node
        .handle()
        .stats_snapshot(0)
        .expect("partition 0 stats")
        .group
        .expect("replicated partition group stats")
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn retired_area(node: u16, stint: u64, epoch: u32, survivor: u16) -> GroupArea {
    let members = Members::from_vec(vec![Member::formation(survivor)]).expect("single survivor");
    let record = GroupRecord {
        epoch,
        q: u64::from(epoch),
        hash: 0x51a7_u64.wrapping_add(u64::from(epoch)),
        first_view: u64::from(epoch) * 2,
        members,
    };
    let area = GroupArea {
        role: MemberRole::Retired,
        mark: AreaMark::None,
        node,
        stint,
        record,
    };
    area.check().expect("valid retired area");
    area
}

fn shutdown_all(nodes: Vec<Option<Runtime<Ledger>>>) {
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}

#[test]
fn lone_segment_batch_uses_two_durable_writes_zero_dir_syncs_and_zero_reader_lists() {
    let disk = sim_disk(101);
    let net = Net::new(1);
    let mut cfg = GroupConfig::new(CLUSTER_ID, 0, 1, GROUP_SEED)
        .with_segments()
        .with_segment_bytes(64 << 10)
        .with_reuse_segments(2);
    cfg.new_group = true;
    cfg.tune = quick;

    let node = start_node(&disk, cfg, net.links(0), |rc| {
        // Keep the standby reader attached without triggering a release yet.
        rc.snapshot_every = 10;
    })
    .expect("segment node started");
    let nodes = vec![Some(node)];

    // Warm up segment 0 and let background preparation of segment 1 finish.
    assert_eq!(deposit(&nodes, "alice", 1, 10).1, 10);
    let n0 = nodes[0].as_ref().expect("node 0 running");
    wait_until("spare segment 1 prepared", || {
        group_stats(n0).disk.segments.prepared >= 2
    });

    let before = group_stats(n0);
    assert_eq!(deposit(&nodes, "alice", 2, 5).1, 15);
    assert_eq!(balance(&nodes, "alice").1, 15);
    let after = group_stats(n0);
    let delta = after.since(&before).disk;

    assert_eq!(delta.appends, 1, "delta={delta:?}");
    assert_eq!(delta.append_calls.durable_writes, 2, "delta={delta:?}");
    assert_eq!(delta.append_calls.dir_syncs, 0, "delta={delta:?}");
    assert_eq!(delta.segments.durable_writes, 2, "delta={delta:?}");
    assert_eq!(delta.segments.append_syncs, 2, "delta={delta:?}");
    assert_eq!(delta.segments.frame_writes, 1, "delta={delta:?}");
    assert_eq!(delta.segments.frames, 1, "delta={delta:?}");
    assert_eq!(delta.segments.marks_at_head, 1, "delta={delta:?}");
    assert_eq!(delta.segments.marks_alone, 1, "delta={delta:?}");
    assert_eq!(delta.segments.append_dir_syncs, 0, "delta={delta:?}");
    assert_eq!(delta.segments.dir_syncs, 0, "delta={delta:?}");
    assert_eq!(delta.reader_lists, 0, "delta={delta:?}");
    assert_eq!(after.disk.reader_lists, 0, "after={after:?}");

    let names = replica_dir(&disk, "batches").list().expect("list log dir");
    assert!(
        names.iter().any(|n| segment_of(n).is_some()),
        "expected .rseg files, got {names:?}"
    );
    assert!(
        names.iter().all(|n| batch_of(n).is_none()),
        "unexpected .batch files in segment log: {names:?}"
    );

    shutdown_all(nodes);
}

#[test]
fn queued_segment_appends_group_in_one_round_with_fifo_prefix_ordering() {
    let disks: Vec<SimDisk> = (0..3).map(|i| sim_disk(200 + i)).collect();
    // Exercise aligned direct-write tracking on all three nodes.
    for d in &disks {
        d.set_direct_align(4096);
    }
    let net = Net::new(3);
    net.record_prepare_oks();

    let mut nodes = Vec::new();
    for (me, d) in disks.iter().enumerate() {
        let mut cfg = GroupConfig::new(CLUSTER_ID, me as u16, 3, GROUP_SEED)
            .with_segments()
            .with_segment_bytes(128 << 10)
            .with_reuse_segments(2)
            .with_data_sync_writes(true)
            .with_group_appends(true);
        cfg.new_group = true;
        cfg.tune = steady_election;
        let rt = start_node(d, cfg, net.links(me as u16), |rc| {
            rc.snapshot_every = 0;
        })
        .expect("node started");
        nodes.push(Some(rt));
    }

    let (leader, bal) = deposit(&nodes, "alice", 1, 10);
    assert_eq!(bal, 10);
    assert_eq!(balance(&nodes, "alice").1, 10);
    let backup = (leader + 1) % 3;
    let backup_rt = nodes[backup].as_ref().expect("backup running");
    wait_until(
        "backup completes warm-up batch, commit superblock, and spare",
        || {
            let g = group_stats(backup_rt);
            g.disk.appends >= 1
                && g.disk.segments.prepared >= 2
                && net.commit_seen_by(backup) >= 1
                && g.disk.others >= 1
                && g.hand.disk_done == g.hand.disk_given
        },
    );
    // Allow any final superblock commit from the warm-up round to settle before pausing writes.
    std::thread::sleep(Duration::from_millis(20));
    wait_until("backup disk queue settled", || {
        let g = group_stats(backup_rt);
        g.hand.disk_done == g.hand.disk_given
    });
    let before = group_stats(backup_rt);
    let before_prepares = net.prepares_sent_to(backup);

    // Hold backup's asynchronous writes at SimClock = 0, issue batch 2 alone
    // until wave 1 is confirmed in flight, then commit batches 3..=7 so they
    // are swept into `SegmentStore`'s grouped queue behind paused wave 1.
    disks[backup].set_faults(Faults {
        latency: (1_000, 1_000),
        ..Faults::default()
    });
    assert_eq!(deposit(&nodes, "alice", 2, 10).1, 20);
    wait_until("backup wave 1 paused in flight", || {
        group_stats(backup_rt).disk.segments.step_waits > before.disk.segments.step_waits
    });
    let after_wave1 = group_stats(backup_rt);
    for i in 3..=7u64 {
        let (_, total) = deposit(&nodes, "alice", u128::from(i), 10);
        assert_eq!(total, i * 10);
    }
    wait_until("backup receives and queues batches 3..=7", || {
        let g = group_stats(backup_rt);
        net.prepares_sent_to(backup) >= before_prepares + 6
            && g.hand.delivered >= after_wave1.hand.delivered + 5
            && g.hand.disk_given >= before.hand.disk_given + 6
    });
    let after_queued_waits = group_stats(backup_rt).disk.segments.step_waits;
    // Wait two disk-loop poll cycles so `run_segment_append_group` sweeps
    // queued appends 3..=7 into `SegmentStore` before wave 1 settles.
    wait_until("disk thread sweeps queued appends into AppendGroup", || {
        group_stats(backup_rt).disk.segments.step_waits >= after_queued_waits + 2
    });

    // Release the paused write; backup settles wave 1 and immediately issues
    // wave 2 carrying wave 1's completion mark plus coalesced batches 3..=7.
    disks[backup].set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disks[backup].clock().advance_to(1_000);
    wait_until("backup finishes all 6 appends", || {
        group_stats(backup_rt).disk.appends >= before.disk.appends + 6
    });

    let delta = group_stats(backup_rt).since(&before).disk;
    assert_eq!(delta.appends, 6, "delta={delta:?}");
    assert_eq!(delta.segments.grouped_batches, 6, "delta={delta:?}");
    assert!(
        delta.segments.groups_submitted < 6,
        "expected coalesced grouped waves: {delta:?}"
    );
    assert!(
        delta.segments.max_group_size >= 2,
        "expected multi-batch coalesced wave: {delta:?}"
    );
    assert!(
        delta.segments.shared_marks >= 1,
        "expected piggybacked shared completion mark: {delta:?}"
    );
    assert!(
        delta.segments.durable_writes < 12,
        "expected fewer durable writes than 2 per batch: {delta:?}"
    );
    assert!(
        delta.segments.direct_writes > 0,
        "expected aligned direct writes on direct_align=4096 disk: {delta:?}"
    );
    assert_eq!(delta.segments.append_dir_syncs, 0, "delta={delta:?}");
    assert_eq!(delta.reader_lists, 0, "delta={delta:?}");

    wait_until("backup PrepareOk reaches LSN 7", || {
        net.prepare_oks_from(backup).last().copied().unwrap_or(0) >= 7
    });
    let oks = net.prepare_oks_from(backup);
    assert!(
        oks.windows(2).all(|w| w[0] <= w[1]),
        "backup PrepareOk heads went backwards: {oks:?}"
    );
    assert!(
        oks.last().copied().unwrap_or(0) >= 7,
        "backup PrepareOk did not reach LSN 7: {oks:?}"
    );

    shutdown_all(nodes);
}

#[test]
fn backup_prepare_ok_covers_only_unbroken_durable_prefix_on_mid_group_failure() {
    const SECRET: u64 = 0x1234_5678_9abc_def0;
    let disks: Vec<SimDisk> = (0..3).map(|i| sim_disk(300 + i)).collect();
    let net = Net::new(3);
    net.record_prepare_oks();

    let mut nodes = Vec::new();
    for (me, d) in disks.iter().enumerate() {
        let mut cfg = GroupConfig::new(CLUSTER_ID, me as u16, 3, GROUP_SEED)
            .with_segments()
            .with_segment_bytes(128 << 10)
            .with_segment_secret(SECRET)
            .with_reuse_segments(2)
            .with_data_sync_writes(true)
            .with_group_appends(true);
        cfg.new_group = true;
        cfg.tune = steady_election;
        let rt = start_node(d, cfg, net.links(me as u16), |rc| {
            rc.snapshot_every = 0;
        })
        .expect("node started");
        nodes.push(Some(rt));
    }

    let (leader, bal) = deposit(&nodes, "acct", 1, 10);
    assert_eq!(bal, 10);
    assert_eq!(balance(&nodes, "acct").1, 10);
    let backup = (leader + 1) % 3;
    let backup_rt = nodes[backup].as_ref().expect("backup running");
    wait_until("backup warm-up durable", || {
        let g = group_stats(backup_rt);
        g.disk.appends >= 1
            && g.disk.segments.prepared >= 2
            && net.commit_seen_by(backup) >= 1
            && g.disk.others >= 1
            && g.hand.disk_done == g.hand.disk_given
    });
    std::thread::sleep(Duration::from_millis(20));
    wait_until("backup disk queue settled", || {
        let g = group_stats(backup_rt);
        g.hand.disk_done == g.hand.disk_given
    });
    let before = group_stats(backup_rt);
    let before_prepares = net.prepares_sent_to(backup);

    // Pause wave 1 (batch 2) on backup until in flight, then commit batches 3..=6
    // so they are swept into the grouped queue behind wave 1.
    disks[backup].set_faults(Faults {
        latency: (1_000, 1_000),
        ..Faults::default()
    });
    assert_eq!(deposit(&nodes, "acct", 2, 10).1, 20);
    wait_until("backup wave 1 paused in flight", || {
        group_stats(backup_rt).disk.segments.step_waits > before.disk.segments.step_waits
    });
    let after_wave1 = group_stats(backup_rt);
    for i in 3..=6u64 {
        let (_, total) = deposit(&nodes, "acct", u128::from(i), 10);
        assert_eq!(total, i * 10);
    }
    wait_until("backup queues batches 3..=6", || {
        let g = group_stats(backup_rt);
        net.prepares_sent_to(backup) >= before_prepares + 5
            && g.hand.delivered >= after_wave1.hand.delivered + 4
            && g.hand.disk_given >= before.hand.disk_given + 5
    });
    let after_queued_waits = group_stats(backup_rt).disk.segments.step_waits;
    wait_until("disk thread sweeps queued appends", || {
        group_stats(backup_rt).disk.segments.step_waits >= after_queued_waits + 2
    });

    // Settle wave 1 (batch 2) so wave 2 (shared mark for batch 2 + frames 3..=6)
    // is submitted at due = 2_000, then inject failure on the following closing
    // mark write for batches 3..=6.
    disks[backup].clock().advance_to(1_000);
    wait_until("wave 1 settled and wave 2 in flight", || {
        group_stats(backup_rt).disk.segments.groups_submitted
            > before.disk.segments.groups_submitted
    });
    disks[backup].fail_next_writes_in("node/p0000/replica/batches", 1);
    disks[backup].set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disks[backup].clock().advance_to(2_000);

    wait_until("backup halts on mid-group write failure", || {
        !backup_rt.health().stopped.is_empty()
    });
    assert_eq!(
        disks[backup]
            .stats_in("node/p0000/replica/batches")
            .failed_writes,
        1,
        "backup must halt on the first failed write without retrying"
    );

    let oks = net.prepare_oks_from(backup);
    assert!(
        oks.windows(2).all(|w| w[0] <= w[1]),
        "backup PrepareOk heads went backwards: {oks:?}"
    );
    let max_head = oks.iter().copied().max().unwrap_or(0);
    assert!(
        max_head < 6,
        "backup acknowledged failed tail batch in PrepareOk: {oks:?}"
    );

    // Shut down all nodes and inspect backup's durable prefix after a crash.
    shutdown_all(nodes);
    disks[backup].set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disks[backup].crash();
    let shape = Shape::new(4096, 32, LogSecret::new(SECRET), CLUSTER_ID).expect("valid shape");
    let (_, boot, _) = SegmentStore::boot(
        replica_dir(&disks[backup], "batches"),
        replica_dir(&disks[backup], "meta"),
        shape,
    )
    .expect("segment store rebooted after crash");
    let mut durable_prefix = 0u64;
    for found in &boot.batches {
        let Some(hdr) = found.header else {
            break;
        };
        if found.first != durable_prefix + 1 {
            break;
        }
        durable_prefix = hdr.last().0;
    }
    assert!(
        max_head <= durable_prefix,
        "backup PrepareOk head {max_head} exceeded durable prefix {durable_prefix} (oks={oks:?})"
    );
}

#[test]
fn segment_store_halts_fail_stop_with_zero_retries_on_write_failure() {
    let disk = sim_disk(401);
    let net = Net::new(1);
    let mut cfg = GroupConfig::new(CLUSTER_ID, 0, 1, GROUP_SEED)
        .with_segments()
        .with_segment_bytes(64 << 10);
    cfg.new_group = true;
    cfg.tune = quick;

    let node = start_node(&disk, cfg, net.links(0), |rc| {
        rc.snapshot_every = 0;
    })
    .expect("node started");
    let nodes = vec![Some(node)];
    assert_eq!(deposit(&nodes, "alice", 1, 10).1, 10);
    let n0 = nodes[0].as_ref().expect("node 0 running");
    wait_until("spare prepared", || {
        group_stats(n0).disk.segments.prepared >= 2
    });

    // Ensure the simulated disk does not gamble failed partial writes into durable
    // storage at failure time, so the unacknowledged batch does not survive crash.
    disk.set_faults(Faults {
        latency: (0, 0),
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    });
    disk.fail_next_writes_in("node/p0000/replica/batches", 1);
    let failed_outcome = answered(n0.handle().command_once(
        "alice",
        IdemKey(2),
        Command::Deposit(5),
    ));
    assert!(
        matches!(
            failed_outcome,
            Outcome::Refused(ref r) if r.code == RefusalCode::Stopped
        ),
        "expected Stopped refusal on failed write, got {failed_outcome:?}"
    );
    wait_until("partition marked stopped", || {
        !n0.health().stopped.is_empty()
    });

    let halted = disk.stats_in("node/p0000/replica/batches");
    assert_eq!(halted.failed_writes, 1, "failed write must not be retried");

    for i in 3..=7u128 {
        let out = answered(
            n0.handle()
                .command_once("alice", IdemKey(i), Command::Deposit(1)),
        );
        assert!(
            matches!(out, Outcome::Refused(ref r) if r.code == RefusalCode::Stopped),
            "command {i} after halt returned {out:?}"
        );
    }
    std::thread::sleep(Duration::from_millis(30));
    let later = disk.stats_in("node/p0000/replica/batches");
    assert_eq!(later.writes, halted.writes, "writes issued after halt");
    assert_eq!(later.syncs, halted.syncs, "syncs issued after halt");
    assert_eq!(
        later.dir_syncs, halted.dir_syncs,
        "dir syncs issued after halt"
    );
    assert_eq!(later.failed_writes, 1, "unexpected extra write failure");

    shutdown_all(nodes);
    disk.crash();

    // Restart and confirm the committed prefix survived while the failed write did not.
    net.restart(0);
    let mut reopen = GroupConfig::new(CLUSTER_ID, 0, 1, GROUP_SEED);
    reopen.tune = quick;
    let restarted = start_node(&disk, reopen, net.links(0), |rc| {
        rc.snapshot_every = 0;
    })
    .expect("restarted segment node");
    let nodes = vec![Some(restarted)];
    assert_eq!(balance(&nodes, "alice").1, 10);
    shutdown_all(nodes);
}

#[test]
fn live_replica_stop_retire_rejoin_and_store_kind_autodetect() {
    // Part 1: live stop, reopen, retire, forget, and rejoin on SegmentStore.
    let seg_disk = sim_disk(501);
    let seg_net = Net::new(1);
    let mut seg_cfg = GroupConfig::new(CLUSTER_ID, 0, 1, GROUP_SEED)
        .with_segments()
        .with_segment_bytes(64 << 10)
        .with_reuse_segments(2);
    seg_cfg.new_group = true;
    seg_cfg.tune = quick;

    let node = start_node(&seg_disk, seg_cfg, seg_net.links(0), |rc| {
        rc.snapshot_every = 0;
    })
    .expect("segment node started");
    let mut nodes = vec![Some(node)];
    assert_eq!(deposit(&nodes, "acct", 1, 25).1, 25);

    let mut node = nodes.pop().flatten().expect("node 0");
    assert!(node.stop_replica(0).expect("stop replica"));
    assert!(!node.replica_running(0));
    node.start_replica(0, false)
        .expect("reopen segment replica");
    assert!(node.replica_running(0));
    nodes.push(Some(node));
    assert_eq!(balance(&nodes, "acct").1, 25);
    assert_eq!(deposit(&nodes, "acct", 2, 15).1, 40);

    let mut node = nodes.pop().flatten().expect("node 0");
    let area = retired_area(0, 1, 2, 1);
    assert!(node.retire_replica(0, area).expect("retire replica"));
    assert!(!node.replica_running(0));
    assert!(node.replica_retired(0));
    assert!(matches!(
        node.start_replica(0, false),
        Err(RuntimeError::Config(_))
    ));
    assert!(matches!(
        node.start_replica(0, true),
        Err(RuntimeError::Config(_))
    ));

    node.forget_replica(0).expect("forget replica");
    assert!(!node.replica_retired(0));
    assert!(
        replica_dir(&seg_disk, "batches")
            .list()
            .expect("list emptied dir")
            .is_empty()
    );

    node.start_replica(0, true)
        .expect("rejoin formatted segment replica");
    assert!(node.replica_running(0));
    nodes.push(Some(node));
    assert_eq!(deposit(&nodes, "acct", 3, 7).1, 7);
    shutdown_all(nodes);

    // Part 2a: reopen existing SegmentStore directory with default (batch) GroupConfig.
    seg_net.restart(0);
    let mut plain_cfg = GroupConfig::new(CLUSTER_ID, 0, 1, GROUP_SEED);
    plain_cfg.tune = quick;
    assert!(!plain_cfg.uses_segments());
    let reopened = start_node(&seg_disk, plain_cfg, seg_net.links(0), |rc| {
        rc.snapshot_every = 0;
    })
    .expect("auto-detected segment store");
    let nodes = vec![Some(reopened)];
    assert_eq!(balance(&nodes, "acct").1, 7);
    assert_eq!(deposit(&nodes, "acct", 4, 3).1, 10);
    assert!(
        group_stats(nodes[0].as_ref().expect("node 0"))
            .disk
            .segments
            .is_active()
    );
    let seg_names = replica_dir(&seg_disk, "batches").list().expect("list");
    assert!(seg_names.iter().any(|n| segment_of(n).is_some()));
    assert!(seg_names.iter().all(|n| batch_of(n).is_none()));
    shutdown_all(nodes);

    // Part 2b: reopen existing BatchStore directory even when GroupConfig sets with_segments().
    let batch_disk = sim_disk(502);
    let batch_net = Net::new(1);
    let mut batch_cfg = GroupConfig::new(CLUSTER_ID, 0, 1, GROUP_SEED);
    batch_cfg.new_group = true;
    batch_cfg.tune = quick;
    let bnode = start_node(&batch_disk, batch_cfg, batch_net.links(0), |rc| {
        rc.snapshot_every = 0;
    })
    .expect("batch node started");
    let nodes = vec![Some(bnode)];
    assert_eq!(deposit(&nodes, "acct", 1, 11).1, 11);
    shutdown_all(nodes);

    batch_net.restart(0);
    let mut opt_seg_cfg = GroupConfig::new(CLUSTER_ID, 0, 1, GROUP_SEED).with_segments();
    opt_seg_cfg.tune = quick;
    let reopened_batch = start_node(&batch_disk, opt_seg_cfg, batch_net.links(0), |rc| {
        rc.snapshot_every = 0;
    })
    .expect("auto-detected batch store");
    let nodes = vec![Some(reopened_batch)];
    assert_eq!(balance(&nodes, "acct").1, 11);
    assert_eq!(deposit(&nodes, "acct", 2, 4).1, 15);
    assert!(
        !group_stats(nodes[0].as_ref().expect("node 0"))
            .disk
            .segments
            .is_active()
    );
    let batch_names = replica_dir(&batch_disk, "batches").list().expect("list");
    assert!(batch_names.iter().any(|n| batch_of(n).is_some()));
    assert!(batch_names.iter().all(|n| segment_of(n).is_none()));
    shutdown_all(nodes);
}

#[test]
fn segment_disk_stats_snapshot_tracks_write_through_and_pool_reuse() {
    const SEG_BYTES: u64 = 12 * 4096;
    let disk = sim_disk(601);
    let net = Net::new(1);
    let mut cfg = GroupConfig::new(CLUSTER_ID, 0, 1, GROUP_SEED)
        .with_segments()
        .with_segment_bytes(SEG_BYTES)
        .with_reuse_segments(2);
    cfg.new_group = true;
    cfg.tune = quick;

    let mut storage = DirStorage::new(disk.dir("node"));
    storage.keep_snapshots = 2;
    let node = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|rc| {
            rc.snapshot_every = 3;
        })
        .storage(storage)
        .group(cfg, net.links(0))
        .start()
        .expect("segment node started");
    let nodes = vec![Some(node)];
    let n0 = nodes[0].as_ref().expect("node 0 running");

    // 12 units per segment fits 5 lone (frame + mark) batches after header + M_0.
    // Commit 18 sequential batches so snapshots release early segments into `.rpool`.
    for i in 1..=18u64 {
        assert_eq!(deposit(&nodes, "pool", u128::from(i), 1).1, i);
    }
    wait_until("released segment enters .rpool", || {
        replica_dir(&disk, "batches")
            .list()
            .is_ok_and(|names| names.iter().any(|n| pool_of(n).is_some()))
    });
    let mid = group_stats(n0);

    // Append past the already-prepared spare segment so the next roll reuses `.rpool`.
    for i in 19..=36u64 {
        assert_eq!(deposit(&nodes, "pool", u128::from(i), 1).1, i);
    }
    wait_until("pooled segment reused", || {
        group_stats(n0).disk.segments.segments_reused >= 1
    });

    let end = group_stats(n0);
    let seg = end.disk.segments;
    assert!(seg.is_active());
    assert!(seg.frames >= 36, "seg={seg:?}");
    assert!(seg.grouped_batches >= 36, "seg={seg:?}");
    assert!(seg.groups_submitted >= 36, "seg={seg:?}");
    assert!(seg.durable_writes >= 72, "seg={seg:?}");
    assert!(seg.segments_zeroed >= 2, "seg={seg:?}");
    assert!(seg.segments_reused >= 1, "seg={seg:?}");
    assert!(seg.write_through_bytes >= SEG_BYTES * 2, "seg={seg:?}");
    assert!(seg.prepared >= 2, "seg={seg:?}");
    assert_eq!(end.disk.reader_lists, 0, "end={end:?}");

    let delta = end.since(&mid);
    assert_eq!(delta.disk.appends, 18, "delta={delta:?}");
    assert!(delta.disk.segments.segments_reused >= 1, "delta={delta:?}");
    let mut doubled = delta.clone();
    doubled.add(&delta);
    assert_eq!(
        doubled.disk.segments.durable_writes,
        delta.disk.segments.durable_writes * 2
    );
    assert_eq!(
        doubled.disk.segments.max_group_size,
        delta.disk.segments.max_group_size
    );

    shutdown_all(nodes);
}
