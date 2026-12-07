//! Runtime test verifying `Replica::note_time` is called at all three places:
//! at open (before the replica's first step, including with `snapshot_every = 0`),
//! at each durable snapshot, and after each peer snapshot install.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Call, DirStorage, GroupConfig, Inbound, Outcome, PeerLinks, ReplicaConfig, Runtime,
    RuntimeConfig,
};
use zr_core::{IdemKey, Nanos, RefusalCode, RoutingSeed, Timestamp};
use zr_io::{Clock, Faults, SimClock, SimDisk};
use zr_testkit::ledger::{Balance, Command, Ledger};

const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([9; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(30);

fn small(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
    c.max_batches = 32;
    c.release_step = 4;
}

/// Real monotonic clock paired with a controllable wall clock (nanoseconds
/// since the Unix epoch) so group timers stay responsive while `Core.at` is
/// deterministic.
struct StepWallClock {
    started: Instant,
    wall_ns: AtomicU64,
}

impl StepWallClock {
    fn new(wall_ns: u64) -> Arc<StepWallClock> {
        Arc::new(StepWallClock {
            started: Instant::now(),
            wall_ns: AtomicU64::new(wall_ns),
        })
    }

    fn set_wall_ns(&self, wall_ns: u64) {
        self.wall_ns.store(wall_ns, Ordering::Release);
    }
}

impl Clock for StepWallClock {
    fn now(&self) -> Nanos {
        self.started.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }

    fn wall(&self) -> Timestamp {
        Timestamp(self.wall_ns.load(Ordering::Acquire))
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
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
            let slot = &mut nodes[usize::from(self.me)];
            let Node::Waiting(waiting) = std::mem::replace(slot, Node::Running(inbound.clone()))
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

fn disk() -> SimDisk {
    let d = SimDisk::new(1, SimClock::new(0));
    d.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    d
}

fn start_node(
    disk: &SimDisk,
    net: &Arc<Net>,
    clock: &Arc<StepWallClock>,
    me: u16,
    new_group: bool,
    snapshot_every: u64,
) -> Runtime<Ledger> {
    let mut gcfg = GroupConfig::new(7, me, 3, GROUP_SEED);
    gcfg.new_group = new_group;
    gcfg.tune = small;
    Runtime::builder(Ledger)
        .partitions(1)
        .clock(clock.clone())
        .configure(move |c: &mut RuntimeConfig| {
            c.snapshot_every = snapshot_every;
        })
        .storage(DirStorage::new(disk.dir("node")))
        .group(gcfg, net.links(me))
        .start()
        .expect("start group replica")
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("no answer within {PATIENCE:?}"))
}

fn deposit(nodes: &[Option<Runtime<Ledger>>], idem: u128) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    let mut at = 0;
    loop {
        assert!(Instant::now() < deadline, "no primary answered deposit");
        let Some(node) = nodes[at].as_ref() else {
            at = (at + 1) % nodes.len();
            continue;
        };
        match answered(
            node.handle()
                .command_once("acct", IdemKey(idem), Command::Deposit(1)),
        ) {
            Outcome::Accepted {
                reply: Balance(balance),
                ..
            } => return balance,
            Outcome::Refused(r)
                if matches!(
                    r.code,
                    RefusalCode::NotLeader
                        | RefusalCode::Overloaded
                        | RefusalCode::Stopped
                        | RefusalCode::ShuttingDown
                ) =>
            {
                if r.code == RefusalCode::NotLeader
                    && let Some(leader) = r.leader
                    && usize::from(leader) != at
                    && nodes[usize::from(leader)].is_some()
                {
                    at = usize::from(leader);
                } else {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("timed out waiting for {what}");
}

#[test]
fn note_time_is_given_at_open_at_each_durable_snapshot_and_at_install_with_the_snapshots_list() {
    let t1 = 1_700_000_000_000_000_000u64;
    let t2 = 1_700_000_600_000_000_000u64;
    let clock = StepWallClock::new(t1);
    let mut disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    let mut nodes: Vec<Option<Runtime<Ledger>>> = (0..3u16)
        .map(|me| {
            Some(start_node(
                &disks[usize::from(me)],
                &net,
                &clock,
                me,
                true,
                8,
            ))
        })
        .collect();

    // 1. Durable snapshot saves advance `note_time` with zero unnoted steps.
    for i in 1..=60u128 {
        assert_eq!(deposit(&nodes, i), i as u64);
    }
    for (idx, slot) in nodes.iter().enumerate() {
        let node = slot.as_ref().unwrap();
        wait_until(&format!("node {idx} durable snapshot note"), || {
            node.group_time_note(0)
                .is_some_and(|n| n.calls >= 1 && n.noted.is_some_and(|(lsn, _)| lsn.0 >= 40))
        });
        let note = node.group_time_note(0).unwrap();
        assert_eq!(note.unnoted_base, 0, "node {idx}: {note:?}");
        assert_eq!(note.base_incarnation, (0, 0));
        assert!(note.noted.unwrap().1.0 >= t1);
    }

    // 2. Restart node 0 from its released log + durable snapshot: `note_time` runs
    //    at open BEFORE the replica's first step, keeping `unnoted_base == 0`.
    nodes[0].take().unwrap().shutdown();
    net.restart(0);
    nodes[0] = Some(start_node(&disks[0], &net, &clock, 0, false, 8));
    wait_until("node 0 open note_time", || {
        nodes[0]
            .as_ref()
            .unwrap()
            .group_time_note(0)
            .is_some_and(|n| n.calls >= 1 && n.noted.is_some_and(|(lsn, _)| lsn.0 >= 40))
    });
    let open_note = nodes[0].as_ref().unwrap().group_time_note(0).unwrap();
    assert_eq!(open_note.unnoted_base, 0, "{open_note:?}");
    assert!(open_note.noted.unwrap().1.0 >= t1);

    // 2b. Restart node 0 with `snapshot_every = 0` (no standby thread) and no sinks:
    //     open still reads the durable snapshot so `note_time` runs before first step.
    nodes[0].take().unwrap().shutdown();
    net.restart(0);
    nodes[0] = Some(start_node(&disks[0], &net, &clock, 0, false, 0));
    wait_until("node 0 open note_time with snapshot_every=0", || {
        nodes[0]
            .as_ref()
            .unwrap()
            .group_time_note(0)
            .is_some_and(|n| n.calls >= 1 && n.noted.is_some_and(|(lsn, _)| lsn.0 >= 40))
    });
    assert_eq!(
        nodes[0]
            .as_ref()
            .unwrap()
            .group_time_note(0)
            .unwrap()
            .unnoted_base,
        0
    );

    // Restore node 0 with snapshotting enabled so nodes 0 and 1 can release past node 2.
    nodes[0].take().unwrap().shutdown();
    net.restart(0);
    nodes[0] = Some(start_node(&disks[0], &net, &clock, 0, false, 8));

    // 3. Wipe node 2's disk, advance wall clock to `t2`, commit enough commands for
    //    nodes 0 and 1 to snapshot and release past LSN 1, then rejoin node 2 so it
    //    installs a snapshot from a peer and receives `note_time` on install.
    nodes[2].take().unwrap().shutdown();
    disks[2] = disk();
    clock.set_wall_ns(t2);
    for i in 61..=180u128 {
        assert_eq!(deposit(&nodes, i), i as u64);
    }
    for idx in [0, 1] {
        let node = nodes[idx].as_ref().unwrap();
        wait_until(&format!("node {idx} snapshot past 120"), || {
            node.group_time_note(0)
                .is_some_and(|n| n.noted.is_some_and(|(lsn, ts)| lsn.0 >= 120 && ts.0 >= t2))
        });
    }

    net.restart(2);
    nodes[2] = Some(start_node(&disks[2], &net, &clock, 2, false, 8));
    wait_until("node 2 install note_time", || {
        nodes[2]
            .as_ref()
            .unwrap()
            .group_time_note(0)
            .is_some_and(|n| {
                n.calls >= 1 && n.noted.is_some_and(|(lsn, ts)| lsn.0 >= 120 && ts.0 >= t2)
            })
    });
    let installed_note = nodes[2].as_ref().unwrap().group_time_note(0).unwrap();
    assert_eq!(installed_note.base_incarnation, (0, 0));

    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
}
