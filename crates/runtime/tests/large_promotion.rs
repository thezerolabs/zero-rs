//! Large-state (500 MiB) 3-replica promotion test verifying single-view
//! election stability across sequential primary kills (`#263`).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Call, DirStorage, GroupConfig, Inbound, Outcome, PeerLinks, ReplicaConfig, Runtime,
    RuntimeConfig,
};
use zr_cluster::Message;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, Lsn, PartitionId,
    QueryCtx, RefusalCode, RoutingSeed, SnapshotCtx,
};
use zr_io::{Faults, SimClock, SimDisk};

const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([0x63; 16]);
const CLUSTER_ID: u64 = 0x0263_0500;
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(30);
const SETTLE: Duration = Duration::from_secs(60);
const STATE_BYTES_500_MIB: usize = 500 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
struct SlabApp {
    applied_events: Arc<std::sync::atomic::AtomicUsize>,
}

#[derive(Clone, Debug, Default)]
struct SlabState {
    buf: Vec<u8>,
    ops: u64,
    checksum: u64,
}

#[derive(Clone, Debug)]
enum SlabCommand {
    Fill { total_bytes: usize, seed: u64 },
    Probe { offset: usize, xor: u8 },
}

#[derive(Clone, Copy, Debug)]
struct SlabQuery;

type SlabSummary = (u64, u64, u64);

const TAG_FILL: u8 = 1;
const TAG_PROBE: u8 = 2;

impl SlabState {
    fn fill_checksum(total_bytes: usize, seed: u64) -> u64 {
        let mut csum = seed ^ (total_bytes as u64);
        let mut off = 0usize;
        while off < total_bytes {
            let tag = seed
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(off as u64);
            csum = csum.rotate_left(7) ^ tag;
            off += 4096;
        }
        csum
    }

    fn apply_fill(&mut self, total_bytes: usize, seed: u64) {
        let base = ((seed & 0x7f) as u8) | 0x21;
        self.buf.clear();
        self.buf.resize(total_bytes, base);
        let mut off = 0usize;
        while off < total_bytes {
            let tag = seed
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(off as u64);
            let bytes = tag.to_le_bytes();
            let take = bytes.len().min(total_bytes - off);
            self.buf[off..off + take].copy_from_slice(&bytes[..take]);
            off += 4096;
        }
        self.ops += 1;
        self.checksum ^= Self::fill_checksum(total_bytes, seed);
    }

    fn apply_probe(&mut self, offset: usize, xor: u8) {
        if !self.buf.is_empty() {
            let idx = offset % self.buf.len();
            self.buf[idx] ^= xor;
            self.checksum = self
                .checksum
                .rotate_left(13)
                .wrapping_add(u64::from(self.buf[idx]))
                ^ (idx as u64);
        }
        self.ops += 1;
    }
}

impl App for SlabApp {
    type Command = SlabCommand;
    type Query = SlabQuery;
    type Fact = SlabCommand;
    type Reply = SlabSummary;
    type Answer = SlabSummary;
    type Rejection = ();
    type State = SlabState;

    fn init(&self, _partition: PartitionId) -> SlabState {
        SlabState::default()
    }

    fn decide(
        &self,
        state: &SlabState,
        command: &SlabCommand,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<SlabCommand>,
    ) -> Result<SlabSummary, ()> {
        facts.push(command.clone());
        let next_ops = state.ops + 1;
        match *command {
            SlabCommand::Fill { total_bytes, seed } => Ok((
                next_ops,
                total_bytes as u64,
                state.checksum ^ SlabState::fill_checksum(total_bytes, seed),
            )),
            SlabCommand::Probe { offset, xor } => {
                let mut next_csum = state.checksum;
                if !state.buf.is_empty() {
                    let idx = offset % state.buf.len();
                    let updated = state.buf[idx] ^ xor;
                    next_csum =
                        next_csum.rotate_left(13).wrapping_add(u64::from(updated)) ^ (idx as u64);
                }
                Ok((next_ops, state.buf.len() as u64, next_csum))
            }
        }
    }

    fn apply(&self, state: &mut SlabState, fact: &SlabCommand, _ctx: &mut ApplyCtx<'_>) {
        match *fact {
            SlabCommand::Fill { total_bytes, seed } => state.apply_fill(total_bytes, seed),
            SlabCommand::Probe { offset, xor } => state.apply_probe(offset, xor),
        }
        self.applied_events.fetch_add(1, Ordering::Release);
    }

    fn query(&self, state: &SlabState, _query: &SlabQuery, _ctx: &QueryCtx<'_>) -> SlabSummary {
        (state.ops, state.buf.len() as u64, state.checksum)
    }

    fn encode_fact(&self, fact: &SlabCommand, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match *fact {
            SlabCommand::Fill { total_bytes, seed } => {
                out.push(TAG_FILL);
                out.extend_from_slice(&(total_bytes as u64).to_le_bytes());
                out.extend_from_slice(&seed.to_le_bytes());
            }
            SlabCommand::Probe { offset, xor } => {
                out.push(TAG_PROBE);
                out.extend_from_slice(&(offset as u64).to_le_bytes());
                out.push(xor);
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<SlabCommand>, CodecError> {
        match bytes.first().copied() {
            Some(TAG_FILL) if bytes.len() == 17 => Ok(DecodeOutcome::Value(SlabCommand::Fill {
                total_bytes: u64::from_le_bytes(bytes[1..9].try_into().unwrap()) as usize,
                seed: u64::from_le_bytes(bytes[9..17].try_into().unwrap()),
            })),
            Some(TAG_PROBE) if bytes.len() == 10 => Ok(DecodeOutcome::Value(SlabCommand::Probe {
                offset: u64::from_le_bytes(bytes[1..9].try_into().unwrap()) as usize,
                xor: bytes[9],
            })),
            _ => Err(CodecError::unsupported()),
        }
    }

    fn encode_reply(&self, reply: &SlabSummary, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.0.to_le_bytes());
        out.extend_from_slice(&reply.1.to_le_bytes());
        out.extend_from_slice(&reply.2.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<SlabSummary>, CodecError> {
        if bytes.len() != 24 {
            return Err(CodecError::unsupported());
        }
        Ok(DecodeOutcome::Value((
            u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        )))
    }

    fn snapshot(&self, state: &SlabState, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.reserve(24 + state.buf.len());
        out.extend_from_slice(&state.ops.to_le_bytes());
        out.extend_from_slice(&state.checksum.to_le_bytes());
        out.extend_from_slice(&(state.buf.len() as u64).to_le_bytes());
        out.extend_from_slice(&state.buf);
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<SlabState, CodecError> {
        if bytes.len() < 24 {
            return Err(CodecError::unsupported());
        }
        let ops = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let checksum = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let len = u64::from_le_bytes(bytes[16..24].try_into().unwrap()) as usize;
        if bytes.len() != 24 + len {
            return Err(CodecError::unsupported());
        }
        Ok(SlabState {
            buf: bytes[24..].to_vec(),
            ops,
            checksum,
        })
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

enum Node {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

struct Net {
    nodes: Mutex<Vec<Node>>,
    cut: Mutex<Vec<bool>>,
    noting: AtomicBool,
    views: Mutex<Vec<u64>>,
}

impl Net {
    fn new(n: usize) -> Arc<Self> {
        Arc::new(Self {
            nodes: Mutex::new((0..n).map(|_| Node::Waiting(VecDeque::new())).collect()),
            cut: Mutex::new(vec![false; n]),
            noting: AtomicBool::new(true),
            views: Mutex::new(vec![0; n]),
        })
    }

    fn highest_view(&self) -> u64 {
        lock(&self.views).iter().copied().max().unwrap_or(0)
    }

    fn cut(&self, node: usize, cut: bool) {
        lock(&self.cut)[node] = cut;
    }

    fn restart(&self, node: usize) {
        lock(&self.nodes)[node] = Node::Waiting(VecDeque::new());
    }

    fn links(self: &Arc<Self>, me: u16) -> Arc<dyn PeerLinks> {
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
        let waiting = {
            let mut nodes = lock(&self.net.nodes);
            let slot = &mut nodes[usize::from(self.me)];
            let Node::Waiting(waiting) = std::mem::replace(slot, Node::Running(inbound.clone()))
            else {
                return Err(io::Error::other("started twice"));
            };
            waiting
        };
        for (version, msg) in waiting {
            inbound.deliver(version, msg);
        }
        Ok(())
    }

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        if self.net.noting.load(Ordering::Relaxed)
            && let Ok(decoded) = Message::decode_at(version, &message)
        {
            let mut views = lock(&self.net.views);
            let v = &mut views[usize::from(self.me)];
            *v = (*v).max(decoded.view);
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
                Some(Node::Running(inb)) => inb.clone(),
                Some(Node::Waiting(q)) if q.len() < 4096 => {
                    q.push_back((version, message));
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

fn fast_disk(seed: u64) -> SimDisk {
    let disk = SimDisk::new(seed, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn tune_timers(c: &mut ReplicaConfig) {
    c.heartbeat = 30 * MS;
    c.election_timeout = 350 * MS;
    c.request_timeout = 80 * MS;
}

fn tune_runtime(cfg: &mut RuntimeConfig) {
    cfg.snapshot_every = 100_000;
    cfg.snapshot_on_shutdown = false;
    cfg.follower_idle = Duration::from_millis(1);
}

fn start_member(
    app: SlabApp,
    disk: &SimDisk,
    me: u16,
    new_group: bool,
    links: Arc<dyn PeerLinks>,
) -> Runtime<SlabApp> {
    let mut gcfg = GroupConfig::new(CLUSTER_ID, me, 3, GROUP_SEED);
    gcfg.new_group = new_group;
    gcfg.tune = tune_timers;
    Runtime::builder(app)
        .partitions(1)
        .configure(tune_runtime)
        .storage(DirStorage::new(disk.dir("node")))
        .group(gcfg, links)
        .start()
        .expect("start group member")
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("call timed out after {PATIENCE:?}"))
}

fn send_cmd(
    nodes: &[Option<Runtime<SlabApp>>],
    idem: u128,
    cmd: SlabCommand,
) -> (usize, Lsn, SlabSummary) {
    let deadline = Instant::now() + SETTLE;
    let mut at = 0usize;
    loop {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for command commit"
        );
        let Some(rt) = nodes[at].as_ref() else {
            at = (at + 1) % nodes.len();
            continue;
        };
        let out = answered(rt.handle().command_once("slab", IdemKey(idem), cmd.clone()));
        match out {
            Outcome::Accepted {
                position, reply, ..
            } => return (at, position.lsn, reply),
            Outcome::Refused(refusal) => match refusal.code {
                RefusalCode::NotLeader => {
                    if let Some(leader) = refusal.leader
                        && usize::from(leader) != at
                        && nodes[usize::from(leader)].is_some()
                    {
                        at = usize::from(leader);
                    } else {
                        at = (at + 1) % nodes.len();
                        thread::sleep(Duration::from_millis(2));
                    }
                }
                RefusalCode::Overloaded | RefusalCode::Stopped | RefusalCode::ShuttingDown => {
                    at = (at + 1) % nodes.len();
                    thread::sleep(Duration::from_millis(2));
                }
                other => panic!("unexpected refusal: {other:?} ({refusal:?})"),
            },
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
}

fn wait_standbys_caught_up(
    apps: &[SlabApp; 3],
    nodes: &[Option<Runtime<SlabApp>>],
    primary: usize,
    expected_ops: usize,
) {
    let deadline = Instant::now() + SETTLE;
    for (idx, slot) in nodes.iter().enumerate() {
        let Some(rt) = slot.as_ref() else {
            continue;
        };
        let want = if idx == primary {
            expected_ops * 2
        } else {
            expected_ops
        };
        loop {
            let stats = rt.handle().stats_snapshot(0).expect("partition 0 stats");
            let lag_zero = stats.followers.iter().all(|f| f.records == 0);
            if apps[idx].applied_events.load(Ordering::Acquire) >= want && lag_zero {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "node {idx} standby lagged (applied_events={} < {want})",
                apps[idx].applied_events.load(Ordering::Acquire)
            );
            thread::sleep(Duration::from_millis(2));
        }
    }
}

#[test]
fn large_500_mib_state_promotes_in_a_single_view_change_per_primary_kill() {
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3).map(|i| fast_disk(100 + i)).collect();
    let apps: [SlabApp; 3] = std::array::from_fn(|_| SlabApp::default());
    let mut nodes: Vec<Option<Runtime<SlabApp>>> = (0..3u16)
        .map(|me| {
            let idx = usize::from(me);
            Some(start_member(
                apps[idx].clone(),
                &disks[idx],
                me,
                true,
                net.links(me),
            ))
        })
        .collect();

    // Populate a full 500 MiB state machine across the 3-replica group.
    let (_, _, fill_reply) = send_cmd(
        &nodes,
        1,
        SlabCommand::Fill {
            total_bytes: STATE_BYTES_500_MIB,
            seed: 0x0263_0500,
        },
    );
    assert_eq!(fill_reply.1, STATE_BYTES_500_MIB as u64);

    let (primary1, _lsn_before_kill1, summary1) = send_cmd(
        &nodes,
        2,
        SlabCommand::Probe {
            offset: 250 * 1024 * 1024 + 17,
            xor: 0x5A,
        },
    );
    wait_standbys_caught_up(&apps, &nodes, primary1, summary1.0 as usize);
    let view_before_kill1 = net.highest_view();

    // Kill primary #1: surviving backup duplicates its 500 MiB standby off the
    // partition thread while keeping heartbeats alive so the group advances by
    // EXACTLY ONE view.
    net.cut(primary1, true);
    nodes[primary1].take().unwrap().shutdown();

    let (primary2, _lsn_after_kill1, summary2) = send_cmd(
        &nodes,
        3,
        SlabCommand::Probe {
            offset: 499 * 1024 * 1024 + 9,
            xor: 0x33,
        },
    );
    assert_ne!(primary2, primary1);
    assert_eq!(summary2.0, summary1.0 + 1);
    assert_eq!(summary2.1, STATE_BYTES_500_MIB as u64);
    let view_after_kill1 = net.highest_view();
    assert_eq!(
        view_after_kill1,
        view_before_kill1 + 1,
        "first 500 MiB primary kill must cause exactly 1 view change (before={view_before_kill1}, after={view_after_kill1})"
    );

    // Rejoin node `primary1` and wait for all 3 standbys to hold `summary2`,
    // then kill `primary2` and verify a second single-view-change 500 MiB promotion.
    // On `primary2`, `Probe` #3 ran on both its promoted Engine and Standby (so
    // total `applied_events` on `primary2` is `summary1.0 + 2 = 4`, i.e., `>= summary2.0`),
    // while `primary1` replays `summary2.0` records onto its Standby on restart.
    apps[primary1].applied_events.store(0, Ordering::Release);
    net.restart(primary1);
    net.cut(primary1, false);
    nodes[primary1] = Some(start_member(
        apps[primary1].clone(),
        &disks[primary1],
        primary1 as u16,
        false,
        net.links(primary1 as u16),
    ));
    // Note: `primary2`'s promoted Engine was duplicated from its Standby (not replayed),
    // so `primary2` ran `apply` `summary1.0` times on its Standby before promotion + `2`
    // times (`Engine` + `Standby`) for `Probe` #3 = `summary1.0 + 2 = summary2.0 + 1`!
    // Pass `primary: usize::MAX` so every node is checked for `>= summary2.0` + `lag_zero`.
    wait_standbys_caught_up(&apps, &nodes, usize::MAX, summary2.0 as usize);

    let view_before_kill2 = net.highest_view();
    assert_eq!(view_before_kill2, view_after_kill1);

    net.cut(primary2, true);
    nodes[primary2].take().unwrap().shutdown();

    let (primary3, _, summary3) = send_cmd(
        &nodes,
        4,
        SlabCommand::Probe {
            offset: 123 * 1024 * 1024 + 3,
            xor: 0x7E,
        },
    );
    assert_ne!(primary3, primary2);
    assert_eq!(summary3.0, summary2.0 + 1);
    assert_eq!(summary3.1, STATE_BYTES_500_MIB as u64);
    let view_after_kill2 = net.highest_view();
    assert_eq!(
        view_after_kill2,
        view_before_kill2 + 1,
        "second 500 MiB primary kill must cause exactly 1 view change (before={view_before_kill2}, after={view_after_kill2})"
    );

    for rt in nodes.into_iter().flatten() {
        rt.shutdown();
    }
}
