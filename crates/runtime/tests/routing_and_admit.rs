//! End-to-end runtime tests for application routing exceptions, edge `Moved`
//! refusals, client cache convergence and hop bounds, post-cut admission
//! refusals, and authenticated per-principal subscriptions (`subscribe_as` +
//! `ApplyCtx::end_subscriptions_for`).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Call, DirStorage, EdgeEvent, EdgePort, GroupConfig, Inbound, Origin, Outcome, PeerLinks,
    ReplicaConfig, Runtime, Subscription,
};
use zr_core::{
    Admit, App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, Lsn, Mark,
    PartitionId, PartitionRule, Position, Publish, QueryCtx, Refusal, RefusalCode, RoutingSeed,
    StateRead,
};
use zr_io::{Faults, SimClock, SimDisk};

const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([19; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(20);
const MAX_HOPS: u32 = 3;

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

// ---- in-memory routing-exception + room-membership application

#[derive(Clone, Debug)]
enum RoomFact {
    Emit {
        topic: Vec<u8>,
        body: Vec<u8>,
    },
    AddMember {
        pk: Vec<u8>,
        caller: Vec<u8>,
    },
    RemoveMember {
        pk: Vec<u8>,
        caller: Vec<u8>,
        topic: Vec<u8>,
        body: Vec<u8>,
        detail: String,
    },
    MoveScope {
        pk: Vec<u8>,
        target: PartitionId,
        topic: Vec<u8>,
        body: Vec<u8>,
    },
}

#[derive(Default)]
struct RoomState {
    partition: PartitionId,
    count: u64,
    guarded: BTreeSet<Vec<u8>>,
    members: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>,
    moved: BTreeMap<Vec<u8>, PartitionId>,
}

/// Shared in-memory directory of placement-key routing exceptions consulted by
/// [`DirApp::route_key`].
#[derive(Clone, Default)]
struct RouteDir {
    routes: Arc<RwLock<HashMap<Vec<u8>, PartitionId>>>,
    lookups: Arc<AtomicU64>,
}

impl RouteDir {
    fn set(&self, pk: &[u8], target: PartitionId) {
        self.routes
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(pk.to_vec(), target);
    }

    fn remove(&self, pk: &[u8]) {
        self.routes
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(pk);
    }

    fn lookups(&self) -> u64 {
        self.lookups.load(Ordering::Relaxed)
    }
}

#[derive(Clone)]
struct DirApp {
    rule: PartitionRule,
    dir: RouteDir,
}

impl DirApp {
    fn prefix(sep: u8, fields: u8, dir: RouteDir) -> DirApp {
        DirApp {
            rule: PartitionRule::prefix(sep, fields).unwrap(),
            dir,
        }
    }

    fn pk<'a>(&self, key: &'a [u8]) -> &'a [u8] {
        self.rule.placement_key(key).unwrap_or(key)
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn take_u32(rest: &mut &[u8]) -> Result<u32, CodecError> {
    if rest.len() < 4 {
        return Err(CodecError::new("truncated u32"));
    }
    let (head, tail) = rest.split_at(4);
    *rest = tail;
    let arr: [u8; 4] = head.try_into().map_err(|_| CodecError::new("bad u32"))?;
    Ok(u32::from_le_bytes(arr))
}

fn take_bytes(rest: &mut &[u8]) -> Result<Vec<u8>, CodecError> {
    let len = take_u32(rest)? as usize;
    if rest.len() < len {
        return Err(CodecError::new("truncated bytes"));
    }
    let (head, tail) = rest.split_at(len);
    *rest = tail;
    Ok(head.to_vec())
}

impl App for DirApp {
    type Command = RoomFact;
    type Query = ();
    type Fact = RoomFact;
    type Reply = PartitionId;
    type Answer = (PartitionId, u64);
    type Rejection = ();
    type State = RoomState;

    fn init(&self, partition: PartitionId) -> RoomState {
        RoomState {
            partition,
            ..RoomState::default()
        }
    }

    fn route_key(&self, placement_key: &[u8]) -> Option<PartitionId> {
        self.dir.lookups.fetch_add(1, Ordering::Relaxed);
        self.dir
            .routes
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(placement_key)
            .copied()
    }

    fn decide(
        &self,
        state: &RoomState,
        command: &RoomFact,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<RoomFact>,
    ) -> Result<PartitionId, ()> {
        facts.push(command.clone());
        Ok(state.partition)
    }

    fn apply(&self, state: &mut RoomState, fact: &RoomFact, ctx: &mut ApplyCtx<'_>) {
        state.count += 1;
        match fact {
            RoomFact::Emit { .. } => {}
            RoomFact::AddMember { pk, caller } => {
                state.guarded.insert(pk.clone());
                state.moved.remove(pk);
                state
                    .members
                    .entry(pk.clone())
                    .or_default()
                    .insert(caller.clone());
            }
            RoomFact::RemoveMember {
                pk, caller, detail, ..
            } => {
                state.guarded.insert(pk.clone());
                if let Some(members) = state.members.get_mut(pk) {
                    members.remove(caller);
                }
                ctx.end_subscriptions_for(
                    pk,
                    caller,
                    Refusal::new(RefusalCode::Forbidden, detail.clone()),
                );
            }
            RoomFact::MoveScope { pk, target, .. } => {
                state.moved.insert(pk.clone(), *target);
                ctx.end_subscriptions(pk, Refusal::moved(Some(*target), "scope moved"));
            }
        }
    }

    fn query(&self, state: &RoomState, _query: &(), _ctx: &QueryCtx<'_>) -> (PartitionId, u64) {
        (state.partition, state.count)
    }

    fn publish(&self, _key: &[u8], fact: &RoomFact, out: &mut Publish<'_>) {
        match fact {
            RoomFact::Emit { topic, body }
            | RoomFact::RemoveMember { topic, body, .. }
            | RoomFact::MoveScope { topic, body, .. } => {
                if !topic.is_empty() {
                    out.push(topic, body);
                }
            }
            RoomFact::AddMember { .. } => {}
        }
    }

    fn admit(
        &self,
        state: &RoomState,
        key: &[u8],
        caller: &[u8],
        _after: Option<Lsn>,
        _store: &dyn StateRead,
    ) -> Admit {
        let pk = self.pk(key);
        if let Some(&target) = state.moved.get(pk) {
            return Admit::Refuse(Refusal::moved(Some(target), "scope moved"));
        }
        if state.guarded.contains(pk) {
            let allowed = state
                .members
                .get(pk)
                .is_some_and(|members| members.contains(caller));
            if !allowed {
                return Admit::Refuse(Refusal::new(RefusalCode::Forbidden, "not a member"));
            }
        }
        Admit::Yes
    }

    fn encode_fact(&self, fact: &RoomFact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match fact {
            RoomFact::Emit { topic, body } => {
                out.push(1);
                put_bytes(out, topic);
                put_bytes(out, body);
            }
            RoomFact::AddMember { pk, caller } => {
                out.push(2);
                put_bytes(out, pk);
                put_bytes(out, caller);
            }
            RoomFact::RemoveMember {
                pk,
                caller,
                topic,
                body,
                detail,
            } => {
                out.push(3);
                put_bytes(out, pk);
                put_bytes(out, caller);
                put_bytes(out, topic);
                put_bytes(out, body);
                put_bytes(out, detail.as_bytes());
            }
            RoomFact::MoveScope {
                pk,
                target,
                topic,
                body,
            } => {
                out.push(4);
                put_bytes(out, pk);
                out.extend_from_slice(&target.to_le_bytes());
                put_bytes(out, topic);
                put_bytes(out, body);
            }
        }
    }

    fn decode_fact(
        &self,
        mut rest: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<RoomFact>, CodecError> {
        let Some((&tag, tail)) = rest.split_first() else {
            return Err(CodecError::new("empty fact"));
        };
        rest = tail;
        let fact = match tag {
            1 => RoomFact::Emit {
                topic: take_bytes(&mut rest)?,
                body: take_bytes(&mut rest)?,
            },
            2 => RoomFact::AddMember {
                pk: take_bytes(&mut rest)?,
                caller: take_bytes(&mut rest)?,
            },
            3 => RoomFact::RemoveMember {
                pk: take_bytes(&mut rest)?,
                caller: take_bytes(&mut rest)?,
                topic: take_bytes(&mut rest)?,
                body: take_bytes(&mut rest)?,
                detail: String::from_utf8(take_bytes(&mut rest)?)
                    .map_err(|_| CodecError::new("bad utf8"))?,
            },
            4 => RoomFact::MoveScope {
                pk: take_bytes(&mut rest)?,
                target: take_u32(&mut rest)?,
                topic: take_bytes(&mut rest)?,
                body: take_bytes(&mut rest)?,
            },
            _ => return Err(CodecError::new("unknown fact tag")),
        };
        if !rest.is_empty() {
            return Err(CodecError::new("trailing bytes"));
        }
        Ok(DecodeOutcome::Value(fact))
    }

    fn encode_reply(&self, reply: &PartitionId, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<PartitionId>, CodecError> {
        let arr: [u8; 4] = bytes
            .try_into()
            .map_err(|_| CodecError::new("bad reply length"))?;
        Ok(DecodeOutcome::Value(u32::from_le_bytes(arr)))
    }
}

// ---- in-process peer links for multi-node group runtimes

enum PeerNode {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

struct Net {
    nodes: Mutex<Vec<PeerNode>>,
}

impl Net {
    fn new(n: usize) -> Arc<Net> {
        Arc::new(Net {
            nodes: Mutex::new((0..n).map(|_| PeerNode::Waiting(VecDeque::new())).collect()),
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
            let PeerNode::Waiting(waiting) =
                std::mem::replace(node, PeerNode::Running(inbound.clone()))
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
                Some(PeerNode::Running(inbound)) => inbound.clone(),
                Some(PeerNode::Waiting(waiting)) if waiting.len() < 4096 => {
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
        lock(&self.net.nodes)[usize::from(self.me)] = PeerNode::Stopped;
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

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("no answer within {PATIENCE:?}"))
}

fn recv_sub(sub: &mut Subscription<DirApp>) -> Outcome<DirApp> {
    sub.recv_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("subscription timed out within {PATIENCE:?}"))
        .expect("subscription ended before expected item")
}

fn poll_edge(port: &mut EdgePort<DirApp>, want_conn: u64, want_req: u64) -> Outcome<DirApp> {
    let deadline = Instant::now() + PATIENCE;
    port.flush();
    while Instant::now() < deadline {
        if let Some(EdgeEvent::Outcome {
            conn,
            request,
            outcome,
        }) = port.poll()
            && conn == want_conn
            && request == want_req
        {
            return outcome;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("edge request ({want_conn}, {want_req}) timed out");
}

fn find_key_for_partition(
    runtime: &Runtime<DirApp>,
    prefix: &str,
    want: PartitionId,
) -> (Vec<u8>, Vec<u8>) {
    let handle = runtime.handle();
    for i in 0..10_000u32 {
        let pk = format!("{prefix}-{i}");
        let key = format!("{pk}:feed");
        if handle.partition_of(key.as_bytes()) == want {
            return (pk.into_bytes(), key.into_bytes());
        }
    }
    panic!("no key hashed to partition {want}");
}

/// Client-side exception cache + partition-target map implementing the shared
/// `Moved` / `NotLeader` redirect loop bounded at [`MAX_HOPS`].
struct RoutingClient {
    ports: Vec<EdgePort<DirApp>>,
    rule: PartitionRule,
    exceptions: HashMap<Vec<u8>, PartitionId>,
    partition_targets: HashMap<PartitionId, usize>,
    at: usize,
    next_req: u64,
    max_hops: u32,
}

impl RoutingClient {
    fn new(ports: Vec<EdgePort<DirApp>>, rule: PartitionRule) -> RoutingClient {
        RoutingClient {
            ports,
            rule,
            exceptions: HashMap::new(),
            partition_targets: HashMap::new(),
            at: 0,
            next_req: 1,
            max_hops: MAX_HOPS,
        }
    }

    fn call_command(
        &mut self,
        key: &[u8],
        idem: u128,
        cmd: RoomFact,
    ) -> (Outcome<DirApp>, u32, usize) {
        let pk = self.rule.placement_key(key).unwrap_or(key).to_vec();
        let mut current = self
            .exceptions
            .get(&pk)
            .and_then(|p| self.partition_targets.get(p).copied())
            .unwrap_or(self.at);
        let mut hops = 0u32;
        loop {
            let req = self.next_req;
            self.next_req += 1;
            let outcome = match self.ports[current].command(
                1,
                req,
                Origin::key(key.to_vec()),
                Some(IdemKey(idem)),
                cmd.clone(),
            ) {
                Ok(()) => poll_edge(&mut self.ports[current], 1, req),
                Err(refusal) => Outcome::Refused(refusal),
            };
            if let Outcome::Accepted { position, .. } = &outcome {
                self.partition_targets.insert(position.partition, current);
                self.at = current;
                return (outcome, hops, current);
            }
            let Outcome::Refused(refusal) = &outcome else {
                return (outcome, hops, current);
            };
            let next = match refusal.code {
                RefusalCode::Moved => {
                    if let Some(p) = refusal.partition {
                        self.exceptions.insert(pk.clone(), p);
                        if let Some(&target) = self.partition_targets.get(&p)
                            && target != current
                        {
                            Some(target)
                        } else if self.ports.len() > 1 {
                            Some((current + 1) % self.ports.len())
                        } else {
                            None
                        }
                    } else {
                        self.exceptions.remove(&pk);
                        None
                    }
                }
                RefusalCode::NotLeader => {
                    let target = refusal
                        .leader
                        .map(usize::from)
                        .filter(|&n| n < self.ports.len() && n != current)
                        .or_else(|| {
                            (self.ports.len() > 1).then(|| (current + 1) % self.ports.len())
                        });
                    if let (Some(p), Some(t)) = (refusal.partition, target) {
                        self.partition_targets.insert(p, t);
                    }
                    target
                }
                _ => None,
            };
            let Some(next) = next else {
                return (outcome, hops, current);
            };
            self.at = next;
            if hops >= self.max_hops {
                return (outcome, hops, current);
            }
            hops += 1;
            current = next;
        }
    }
}

/// Waits until a probe command on `key` succeeds on `node`, proving its
/// primary has elected and promoted.
fn wait_node_serves(node: &Runtime<DirApp>, key: &[u8], idem_base: u128) -> Position {
    let deadline = Instant::now() + PATIENCE;
    let mut attempt = 0u128;
    while Instant::now() < deadline {
        attempt += 1;
        let out = answered(node.handle().command_once(
            key.to_vec(),
            IdemKey(idem_base + attempt),
            RoomFact::Emit {
                topic: Vec::new(),
                body: Vec::new(),
            },
        ));
        match out {
            Outcome::Accepted { position, .. } => return position,
            Outcome::Refused(r)
                if matches!(r.code, RefusalCode::NotLeader | RefusalCode::Overloaded) =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            other => panic!("unexpected probe outcome: {other:?}"),
        }
    }
    panic!("node did not start serving within {PATIENCE:?}");
}

// ---- tests

#[test]
fn single_node_routes_exception_directly_on_edge_thread_and_falls_back_on_invalid() {
    let dir = RouteDir::default();
    let rule = PartitionRule::prefix(b':', 1).unwrap();
    let runtime = Runtime::builder(DirApp::prefix(b':', 1, dir.clone()))
        .partitions(4)
        .partition_rule(rule)
        .memory()
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut port = runtime.edge(|| {}).unwrap();

    let (pk, key) = find_key_for_partition(&runtime, "room", 0);
    let target: PartitionId = 2;

    // Install exception: pk -> partition 2 (different from default hash 0).
    dir.set(&pk, target);
    assert_eq!(handle.partition_of(&key), target);
    assert_eq!(port.partition_of(&key), target);

    // Command through EdgePort consults route_key on the edge thread only
    // (never on the partition thread) and lands directly on partition 2.
    let before_lookups = dir.lookups();
    port.command(
        1,
        1,
        Origin::key(key.clone()),
        None,
        RoomFact::Emit {
            topic: key.clone(),
            body: b"direct".to_vec(),
        },
    )
    .expect("edge accepts locally-led routed key");
    assert_eq!(
        dir.lookups(),
        before_lookups + 1,
        "route_key must run synchronously on the calling edge thread"
    );
    let outcome = poll_edge(&mut port, 1, 1);
    match outcome {
        Outcome::Accepted {
            position, reply, ..
        } => {
            assert_eq!(position.partition, target);
            assert_eq!(reply, target);
        }
        other => panic!("expected Accepted on target partition, got {other:?}"),
    }
    assert_eq!(
        dir.lookups(),
        before_lookups + 1,
        "partition thread must not call route_key"
    );

    // Query and Handle command both hit partition 2 directly.
    match answered(handle.query(key.clone(), ())) {
        Outcome::Answer {
            position,
            answer: (part, count),
        } => {
            assert_eq!(position.partition, target);
            assert_eq!(part, target);
            assert_eq!(count, 1);
        }
        other => panic!("expected Answer on target partition, got {other:?}"),
    }

    // Out-of-range exception (>= partitions) falls back cleanly to default hash 0.
    dir.set(&pk, 99);
    assert_eq!(handle.partition_of(&key), 0);
    match answered(handle.command(
        key.clone(),
        RoomFact::Emit {
            topic: key.clone(),
            body: b"fallback".to_vec(),
        },
    )) {
        Outcome::Accepted {
            position, reply, ..
        } => {
            assert_eq!(position.partition, 0);
            assert_eq!(reply, 0);
        }
        other => panic!("expected fallback to partition 0, got {other:?}"),
    }

    // Removing the exception restores default hash routing.
    dir.remove(&pk);
    assert_eq!(handle.partition_of(&key), 0);

    drop(port);
    runtime.shutdown();
}

#[test]
fn non_leader_edge_refuses_moved_and_client_converges_and_cuts_loops() {
    // Two single-replica group nodes covering partitions 0 and 1 separately:
    // node 0 leads partition 0 (empty slot for 1); node 1 leads partition 1
    // (empty slot for 0).
    let rule = PartitionRule::prefix(b':', 1).unwrap();
    let dir0 = RouteDir::default();
    let dir1 = RouteDir::default();

    let disk0 = disk();
    let disk1 = disk();
    let net0 = Net::new(1);
    let net1 = Net::new(1);

    let mut cfg0 = GroupConfig::new(101, 0, 1, GROUP_SEED).with_initial_partitions([0]);
    cfg0.new_group = true;
    cfg0.tune = quick;
    let node0 = Runtime::builder(DirApp::prefix(b':', 1, dir0.clone()))
        .partitions(2)
        .partition_rule(rule)
        .storage(DirStorage::new(disk0.dir("n0")))
        .group(cfg0, net0.links(0))
        .start()
        .unwrap();

    let mut cfg1 = GroupConfig::new(102, 0, 1, GROUP_SEED).with_initial_partitions([1]);
    cfg1.new_group = true;
    cfg1.tune = quick;
    let node1 = Runtime::builder(DirApp::prefix(b':', 1, dir1.clone()))
        .partitions(2)
        .partition_rule(rule)
        .storage(DirStorage::new(disk1.dir("n1")))
        .group(cfg1, net1.links(0))
        .start()
        .unwrap();

    let (pk0, key0) = find_key_for_partition(&node0, "acct", 0);
    let (_pk1, key1) = find_key_for_partition(&node0, "acct", 1);

    // Wait for both nodes to become primaries of their respective partitions.
    let p0 = wait_node_serves(&node0, &key0, 1_000);
    let p1 = wait_node_serves(&node1, &key1, 2_000);
    assert_eq!(p0.partition, 0);
    assert_eq!(p1.partition, 1);

    // Move `pk0` (which hashes to 0) to partition 1 via routing exception.
    dir0.set(&pk0, 1);
    dir1.set(&pk0, 1);

    // Every key-bearing entry point on node 0 refuses synchronously with Moved(1).
    let mut edge0 = node0.edge(|| {}).unwrap();
    let cmd_err = edge0
        .command(
            1,
            1,
            Origin::key(key0.clone()),
            None,
            RoomFact::Emit {
                topic: key0.clone(),
                body: b"x".to_vec(),
            },
        )
        .expect_err("command on non-leader node must refuse Moved");
    assert_eq!(cmd_err.code, RefusalCode::Moved);
    assert_eq!(cmd_err.partition, Some(1));

    let query_err = edge0
        .query(1, 2, Origin::key(key0.clone()), None, ())
        .expect_err("query on non-leader node must refuse Moved");
    assert_eq!(query_err.code, RefusalCode::Moved);
    assert_eq!(query_err.partition, Some(1));

    let sig_err = edge0
        .signal(1, 3, key0.clone(), Bytes::from_static(b"ping"))
        .expect_err("signal on non-leader node must refuse Moved");
    assert_eq!(sig_err.code, RefusalCode::Moved);
    assert_eq!(sig_err.partition, Some(1));

    let sub_err = edge0
        .subscribe_as(1, 4, key0.clone(), None, b"alice".as_slice())
        .expect_err("subscribe_as on non-leader node must refuse Moved");
    assert_eq!(sub_err.code, RefusalCode::Moved);
    assert_eq!(sub_err.partition, Some(1));

    let unsub_err = edge0
        .unsubscribe(1, 5, key0.clone())
        .expect_err("unsubscribe on non-leader node must refuse Moved");
    assert_eq!(unsub_err.code, RefusalCode::Moved);
    assert_eq!(unsub_err.partition, Some(1));

    // Handle calls also refuse with Moved(1).
    match answered(node0.handle().query(key0.clone(), ())) {
        Outcome::Refused(r) => {
            assert_eq!(r.code, RefusalCode::Moved);
            assert_eq!(r.partition, Some(1));
        }
        other => panic!("expected Handle Moved refusal, got {other:?}"),
    }
    let mut h_sub = node0
        .handle()
        .subscribe_as(key0.clone(), None, b"alice".as_slice());
    match recv_sub(&mut h_sub) {
        Outcome::Refused(r) => {
            assert_eq!(r.code, RefusalCode::Moved);
            assert_eq!(r.partition, Some(1));
        }
        other => panic!("expected Handle::subscribe_as Moved refusal, got {other:?}"),
    }
    drop(h_sub);

    // End-to-end client: starts with stale directory pointing pk0 at node 0,
    // receives Moved(1), follows to node 1 in 1 hop, caches pk0 -> 1, and
    // serves the next request with 0 extra hops.
    let edge1 = node1.edge(|| {}).unwrap();
    let mut client = RoutingClient::new(vec![edge0, edge1], rule);
    client.exceptions.insert(pk0.clone(), 0);
    client.partition_targets.insert(0, 0);

    let (first, hops1, served_by1) = client.call_command(
        &key0,
        5001,
        RoomFact::Emit {
            topic: key0.clone(),
            body: b"moved-1".to_vec(),
        },
    );
    assert!(matches!(
        first,
        Outcome::Accepted { position, reply, .. } if position.partition == 1 && reply == 1
    ));
    assert_eq!(hops1, 1, "stale directory corrected in 1 hop");
    assert_eq!(served_by1, 1);

    // Pin client default node back to 0 to prove the exception cache routes
    // straight to node 1 with zero extra hops.
    client.at = 0;
    let (second, hops2, served_by2) = client.call_command(
        &key0,
        5002,
        RoomFact::Emit {
            topic: key0.clone(),
            body: b"cached-2".to_vec(),
        },
    );
    assert!(matches!(
        second,
        Outcome::Accepted { position, reply, .. } if position.partition == 1 && reply == 1
    ));
    assert_eq!(hops2, 0, "cached exception must take zero extra hops");
    assert_eq!(served_by2, 1);

    // Loop of exceptions: node 0 routes pk0 -> 1 (not led by 0), node 1 routes
    // pk0 -> 0 (not led by 1). The shared hop bound cuts the loop at MAX_HOPS.
    dir0.set(&pk0, 1);
    dir1.set(&pk0, 0);
    let (looped, loop_hops, _) = client.call_command(
        &key0,
        5003,
        RoomFact::Emit {
            topic: key0.clone(),
            body: b"loop".to_vec(),
        },
    );
    match looped {
        Outcome::Refused(r) => {
            assert_eq!(r.code, RefusalCode::Moved);
            assert!(matches!(r.partition, Some(0 | 1)));
        }
        other => panic!("expected loop to terminate in Moved refusal, got {other:?}"),
    }
    assert_eq!(
        loop_hops, MAX_HOPS,
        "exception loop must stop at shared MAX_HOPS bound"
    );

    drop(client);
    node0.shutdown();
    node1.shutdown();
}

#[test]
fn backup_replica_refuses_moved_for_routed_exception_and_not_leader_without_exception() {
    // Three-node replicated group with 2 partitions; every node holds replicas
    // of both partitions. Any non-primary node for partition 1 holds a live
    // backup replica (`no_replica == false`, `leads == false`).
    let rule = PartitionRule::prefix(b':', 1).unwrap();
    let dirs: Vec<RouteDir> = (0..3).map(|_| RouteDir::default()).collect();
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    let nodes: Vec<Runtime<DirApp>> = (0..3u16)
        .map(|me| {
            let mut cfg = GroupConfig::new(202, me, 3, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = quick;
            Runtime::builder(DirApp::prefix(b':', 1, dirs[usize::from(me)].clone()))
                .partitions(2)
                .partition_rule(rule)
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .group(cfg, net.links(me))
                .start()
                .unwrap()
        })
        .collect();

    let (pk0, key0) = find_key_for_partition(&nodes[0], "grp", 0);
    let (_pk1, key1) = find_key_for_partition(&nodes[0], "grp", 1);

    // Find the elected primary of partition 1.
    let deadline = Instant::now() + PATIENCE;
    let mut primary1 = None;
    let mut idem = 10_000u128;
    while Instant::now() < deadline && primary1.is_none() {
        for (i, node) in nodes.iter().enumerate() {
            idem += 1;
            let out = answered(node.handle().command_once(
                key1.clone(),
                IdemKey(idem),
                RoomFact::Emit {
                    topic: Vec::new(),
                    body: Vec::new(),
                },
            ));
            if let Outcome::Accepted { position, .. } = out {
                assert_eq!(position.partition, 1);
                primary1 = Some(i);
                break;
            }
        }
        if primary1.is_none() {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let primary1 = primary1.expect("partition 1 elected a primary");
    let backup1 = (primary1 + 1) % 3;

    // Without an exception, a key hashing to partition 1 sent to backup1 gets
    // the ordinary NotLeader refusal.
    match answered(nodes[backup1].handle().query(key1.clone(), ())) {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::NotLeader),
        other => panic!("backup must refuse un-excepted key with NotLeader, got {other:?}"),
    }

    // With an exception naming partition 1, backup1's edge refuses Moved(1)
    // immediately because backup1 does not lead partition 1.
    dirs[backup1].set(&pk0, 1);
    let mut backup_edge = nodes[backup1].edge(|| {}).unwrap();
    let err = backup_edge
        .query(1, 1, Origin::key(key0.clone()), None, ())
        .expect_err("backup edge must refuse routed exception with Moved");
    assert_eq!(err.code, RefusalCode::Moved);
    assert_eq!(err.partition, Some(1));

    // On primary1, the same exception is served directly on partition 1.
    dirs[primary1].set(&pk0, 1);
    match answered(nodes[primary1].handle().query(key0.clone(), ())) {
        Outcome::Answer { position, .. } => assert_eq!(position.partition, 1),
        other => panic!("primary of target partition must answer, got {other:?}"),
    }

    drop(backup_edge);
    for node in nodes {
        node.shutdown();
    }
}

#[test]
fn subscribe_to_old_home_after_cut_is_refused_moved_at_admission() {
    let dir = RouteDir::default();
    let rule = PartitionRule::prefix(b':', 1).unwrap();
    let runtime = Runtime::builder(DirApp::prefix(b':', 1, dir.clone()))
        .partitions(2)
        .partition_rule(rule)
        .memory()
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut port = runtime.edge(|| {}).unwrap();

    let (pk, key) = find_key_for_partition(&runtime, "room", 0);

    // Subscribe on the old home (partition 0) before the cut.
    let mut live_sub = handle.subscribe_as(key.clone(), None, b"alice".as_slice());
    assert!(matches!(
        recv_sub(&mut live_sub),
        Outcome::Subscribed { .. }
    ));

    // Cut the placement key over to partition 1 on the old home: apply marks
    // state.moved[pk] = 1 and ends all subscriptions under pk.
    let cut = answered(handle.command(
        key.clone(),
        RoomFact::MoveScope {
            pk: pk.clone(),
            target: 1,
            topic: key.clone(),
            body: b"final-before-cut".to_vec(),
        },
    ));
    assert!(matches!(cut, Outcome::Accepted { position, .. } if position.partition == 0));

    // Existing subscriber receives the final item up to the cut, then Ended(Moved(1)).
    match recv_sub(&mut live_sub) {
        Outcome::Push { body, .. } => assert_eq!(&body[..], b"final-before-cut"),
        other => panic!("expected final push before cut, got {other:?}"),
    }
    match recv_sub(&mut live_sub) {
        Outcome::Ended { refusal, .. } => {
            assert_eq!(refusal.code, RefusalCode::Moved);
            assert_eq!(refusal.partition, Some(1));
        }
        other => panic!("expected Ended(Moved(1)), got {other:?}"),
    }
    assert!(
        live_sub
            .recv_timeout(Duration::from_millis(50))
            .unwrap()
            .is_none(),
        "no items may arrive after Ended"
    );

    // Keep route_key empty so a stale subscribe still reaches old home P0:
    // App::admit runs in command order on P0 and refuses Moved(1).
    let mut late_handle = handle.subscribe_as(key.clone(), None, b"alice".as_slice());
    match recv_sub(&mut late_handle) {
        Outcome::Refused(r) => {
            assert_eq!(r.code, RefusalCode::Moved);
            assert_eq!(r.partition, Some(1));
        }
        other => panic!("expected Handle::subscribe_as refusal Moved(1), got {other:?}"),
    }

    port.subscribe_as(1, 10, key.clone(), None, b"alice".as_slice())
        .expect("old home queues subscribe for admission");
    match poll_edge(&mut port, 1, 10) {
        Outcome::Refused(r) => {
            assert_eq!(r.code, RefusalCode::Moved);
            assert_eq!(r.partition, Some(1));
        }
        other => panic!("expected EdgePort::subscribe_as refusal Moved(1), got {other:?}"),
    }

    drop(port);
    runtime.shutdown();
}

#[test]
fn subscribe_as_ends_removed_principal_while_other_principal_and_anonymous_continue() {
    let dir = RouteDir::default();
    let rule = PartitionRule::prefix(b':', 1).unwrap();
    let runtime = Runtime::builder(DirApp::prefix(b':', 1, dir))
        .partitions(2)
        .partition_rule(rule)
        .memory()
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut port = runtime.edge(|| {}).unwrap();

    let (pk, key) = find_key_for_partition(&runtime, "chat", 0);

    // Admit alice and bob into the room.
    assert!(matches!(
        answered(handle.command(
            key.clone(),
            RoomFact::AddMember {
                pk: pk.clone(),
                caller: b"alice".to_vec(),
            },
        )),
        Outcome::Accepted { .. }
    ));
    assert!(matches!(
        answered(handle.command(
            key.clone(),
            RoomFact::AddMember {
                pk: pk.clone(),
                caller: b"bob".to_vec(),
            },
        )),
        Outcome::Accepted { .. }
    ));

    // Unauthorized caller is refused by App::admit through both Handle and EdgePort.
    let mut mallory = handle.subscribe_as(key.clone(), None, b"mallory".as_slice());
    match recv_sub(&mut mallory) {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::Forbidden),
        other => panic!("expected Forbidden for mallory, got {other:?}"),
    }
    port.subscribe_as(1, 1, key.clone(), None, b"mallory".as_slice())
        .unwrap();
    match poll_edge(&mut port, 1, 1) {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::Forbidden),
        other => panic!("expected Forbidden on EdgePort for mallory, got {other:?}"),
    }

    // Open alice (via both Handle and EdgePort), bob (via Handle), and an
    // anonymous subscription (via Handle::subscribe) on the same shared stream.
    let mut alice_h = handle.subscribe_as(key.clone(), None, b"alice".as_slice());
    let mut bob_h = handle.subscribe_as(key.clone(), None, b"bob".as_slice());
    let mut anon_h = handle.subscribe(key.clone());
    port.subscribe_as(1, 2, key.clone(), None, b"alice".as_slice())
        .unwrap();

    assert!(matches!(recv_sub(&mut alice_h), Outcome::Subscribed { .. }));
    assert!(matches!(recv_sub(&mut bob_h), Outcome::Subscribed { .. }));
    assert!(matches!(recv_sub(&mut anon_h), Outcome::Subscribed { .. }));
    assert!(matches!(
        poll_edge(&mut port, 1, 2),
        Outcome::Subscribed { .. }
    ));

    // Publish an item before removal: every subscriber receives it.
    let before = answered(handle.command(
        key.clone(),
        RoomFact::Emit {
            topic: key.clone(),
            body: b"hello-all".to_vec(),
        },
    ));
    let before_pos = match before {
        Outcome::Accepted { position, .. } => position,
        other => panic!("expected Accepted, got {other:?}"),
    };
    for sub in [&mut alice_h, &mut bob_h, &mut anon_h] {
        match recv_sub(sub) {
            Outcome::Push { body, .. } => assert_eq!(&body[..], b"hello-all"),
            other => panic!("expected hello-all push, got {other:?}"),
        }
    }
    match poll_edge(&mut port, 1, 2) {
        Outcome::Push { body, .. } => assert_eq!(&body[..], b"hello-all"),
        other => panic!("expected hello-all on edge, got {other:?}"),
    }

    // Remove alice: alice gets the item emitted in the removal fact, then
    // Ended(Forbidden), while bob and anon continue uninterrupted.
    assert!(matches!(
        answered(handle.command(
            key.clone(),
            RoomFact::RemoveMember {
                pk: pk.clone(),
                caller: b"alice".to_vec(),
                topic: key.clone(),
                body: b"alice-removed".to_vec(),
                detail: "removed from chat".to_string(),
            },
        )),
        Outcome::Accepted { .. }
    ));

    // Subsequent message after alice's removal.
    assert!(matches!(
        answered(handle.command(
            key.clone(),
            RoomFact::Emit {
                topic: key.clone(),
                body: b"after-kick-secret".to_vec(),
            },
        )),
        Outcome::Accepted { .. }
    ));

    // Alice on Handle: receives "alice-removed", then Ended(Forbidden), nothing more.
    match recv_sub(&mut alice_h) {
        Outcome::Push { body, .. } => assert_eq!(&body[..], b"alice-removed"),
        other => panic!("expected removal-record item for alice, got {other:?}"),
    }
    match recv_sub(&mut alice_h) {
        Outcome::Ended { refusal, .. } => {
            assert_eq!(refusal.code, RefusalCode::Forbidden);
            assert_eq!(refusal.detail, "removed from chat");
        }
        other => panic!("expected Ended(Forbidden) for alice, got {other:?}"),
    }
    assert!(
        alice_h
            .recv_timeout(Duration::from_millis(50))
            .unwrap()
            .is_none(),
        "removed principal must receive zero items after Ended"
    );

    // Alice on EdgePort: receives "alice-removed", then Ended(Forbidden).
    match poll_edge(&mut port, 1, 2) {
        Outcome::Push { body, .. } => assert_eq!(&body[..], b"alice-removed"),
        other => panic!("expected removal-record item on edge for alice, got {other:?}"),
    }
    match poll_edge(&mut port, 1, 2) {
        Outcome::Ended { refusal, .. } => {
            assert_eq!(refusal.code, RefusalCode::Forbidden);
            assert_eq!(refusal.detail, "removed from chat");
        }
        other => panic!("expected Ended(Forbidden) on edge for alice, got {other:?}"),
    }

    // Bob and anonymous continue receiving both "alice-removed" and "after-kick-secret".
    for sub in [&mut bob_h, &mut anon_h] {
        match recv_sub(sub) {
            Outcome::Push { body, .. } => assert_eq!(&body[..], b"alice-removed"),
            other => panic!("expected alice-removed for continuing sub, got {other:?}"),
        }
        match recv_sub(sub) {
            Outcome::Push { body, .. } => assert_eq!(&body[..], b"after-kick-secret"),
            other => panic!("expected after-kick-secret for continuing sub, got {other:?}"),
        }
    }

    // Late catch-up subscribe_as by removed alice is refused Forbidden; bob
    // can still catch up from before_pos.
    let mut alice_late = handle.subscribe_as(
        key.clone(),
        Some(Mark::whole(before_pos)),
        b"alice".as_slice(),
    );
    match recv_sub(&mut alice_late) {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::Forbidden),
        other => panic!("removed alice must be refused on re-subscribe, got {other:?}"),
    }
    let mut bob_catchup = handle.subscribe_as(
        key.clone(),
        Some(Mark::whole(before_pos)),
        b"bob".as_slice(),
    );
    assert!(matches!(
        recv_sub(&mut bob_catchup),
        Outcome::Subscribed { .. }
    ));
    match recv_sub(&mut bob_catchup) {
        Outcome::Push { body, .. } => assert_eq!(&body[..], b"alice-removed"),
        other => panic!("bob catch-up expected alice-removed, got {other:?}"),
    }
    match recv_sub(&mut bob_catchup) {
        Outcome::Push { body, .. } => assert_eq!(&body[..], b"after-kick-secret"),
        other => panic!("bob catch-up expected after-kick-secret, got {other:?}"),
    }

    drop(port);
    runtime.shutdown();
}

#[test]
fn replicated_group_subscribe_as_and_removal_through_member() {
    let rule = PartitionRule::prefix(b':', 1).unwrap();
    let dirs: Vec<RouteDir> = (0..3).map(|_| RouteDir::default()).collect();
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let net = Net::new(3);
    let nodes: Vec<Runtime<DirApp>> = (0..3u16)
        .map(|me| {
            let mut cfg = GroupConfig::new(303, me, 3, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = quick;
            Runtime::builder(DirApp::prefix(b':', 1, dirs[usize::from(me)].clone()))
                .partitions(1)
                .partition_rule(rule)
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .group(cfg, net.links(me))
                .start()
                .unwrap()
        })
        .collect();

    let pk = b"team".to_vec();
    let key = b"team:events".to_vec();

    // Find the elected primary of partition 0.
    let deadline = Instant::now() + PATIENCE;
    let mut primary = None;
    let mut idem = 30_000u128;
    while Instant::now() < deadline && primary.is_none() {
        for (i, node) in nodes.iter().enumerate() {
            idem += 1;
            let out = answered(node.handle().command_once(
                key.clone(),
                IdemKey(idem),
                RoomFact::AddMember {
                    pk: pk.clone(),
                    caller: b"alice".to_vec(),
                },
            ));
            if matches!(out, Outcome::Accepted { .. }) {
                primary = Some(i);
                break;
            }
        }
        if primary.is_none() {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let primary = primary.expect("group elected primary");
    let handle = nodes[primary].handle();
    let mut port = nodes[primary].edge(|| {}).unwrap();

    idem += 1;
    assert!(matches!(
        answered(handle.command_once(
            key.clone(),
            IdemKey(idem),
            RoomFact::AddMember {
                pk: pk.clone(),
                caller: b"bob".to_vec(),
            },
        )),
        Outcome::Accepted { .. }
    ));

    // Unauthorized caller refused on replicated primary.
    let mut denied = handle.subscribe_as(key.clone(), None, b"eve".as_slice());
    match recv_sub(&mut denied) {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::Forbidden),
        other => panic!("expected Forbidden on group primary, got {other:?}"),
    }

    // Authenticated subscriptions on both Handle and EdgePort.
    let mut alice = handle.subscribe_as(key.clone(), None, b"alice".as_slice());
    let mut bob = handle.subscribe_as(key.clone(), None, b"bob".as_slice());
    port.subscribe_as(1, 7, key.clone(), None, b"alice".as_slice())
        .unwrap();
    assert!(matches!(recv_sub(&mut alice), Outcome::Subscribed { .. }));
    assert!(matches!(recv_sub(&mut bob), Outcome::Subscribed { .. }));
    assert!(matches!(
        poll_edge(&mut port, 1, 7),
        Outcome::Subscribed { .. }
    ));

    // Remove alice and emit another message afterward.
    idem += 1;
    assert!(matches!(
        answered(handle.command_once(
            key.clone(),
            IdemKey(idem),
            RoomFact::RemoveMember {
                pk: pk.clone(),
                caller: b"alice".to_vec(),
                topic: key.clone(),
                body: b"kick-alice".to_vec(),
                detail: "kicked".to_string(),
            },
        )),
        Outcome::Accepted { .. }
    ));
    idem += 1;
    assert!(matches!(
        answered(handle.command_once(
            key.clone(),
            IdemKey(idem),
            RoomFact::Emit {
                topic: key.clone(),
                body: b"bob-only".to_vec(),
            },
        )),
        Outcome::Accepted { .. }
    ));

    // Alice gets kick-alice + Ended(Forbidden) and nothing after.
    match recv_sub(&mut alice) {
        Outcome::Push { body, .. } => assert_eq!(&body[..], b"kick-alice"),
        other => panic!("expected kick-alice for alice, got {other:?}"),
    }
    match recv_sub(&mut alice) {
        Outcome::Ended { refusal, .. } => assert_eq!(refusal.code, RefusalCode::Forbidden),
        other => panic!("expected Ended(Forbidden) for alice, got {other:?}"),
    }
    assert!(
        alice
            .recv_timeout(Duration::from_millis(50))
            .unwrap()
            .is_none()
    );

    match poll_edge(&mut port, 1, 7) {
        Outcome::Push { body, .. } => assert_eq!(&body[..], b"kick-alice"),
        other => panic!("expected kick-alice on edge, got {other:?}"),
    }
    match poll_edge(&mut port, 1, 7) {
        Outcome::Ended { refusal, .. } => assert_eq!(refusal.code, RefusalCode::Forbidden),
        other => panic!("expected Ended(Forbidden) on edge, got {other:?}"),
    }

    // Bob continues uninterrupted.
    match recv_sub(&mut bob) {
        Outcome::Push { body, .. } => assert_eq!(&body[..], b"kick-alice"),
        other => panic!("expected kick-alice for bob, got {other:?}"),
    }
    match recv_sub(&mut bob) {
        Outcome::Push { body, .. } => assert_eq!(&body[..], b"bob-only"),
        other => panic!("expected bob-only for bob, got {other:?}"),
    }

    drop(port);
    for node in nodes {
        node.shutdown();
    }
}
