//! Integration tests for `GroupClient` fleet routing backed by
//! `zr_core::placement::Routes`: 7-node single-seed discovery and moves within
//! two hops, rank ordering and own-over-failed-relayed replacement, combined
//! `Moved` + `NotLeader` hop bounds, retry safety, `record_members`/`update_route`,
//! and TLS learned-redirect trust enforcement.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bytes::Bytes;
use zero_rs_client::{
    FrameLimits, GroupClient, IdemKey, Kind, Lsn, MAX_HOPS, Message, Outbound, PartitionId,
    Partitioner, Position, Refusal, RefusalCode, RefusalRoute, Reply,
};
use zr_core::RoutingHash;
use zr_core::placement::{Address, Entry, Member, NodeId, USE_CLIENT, ring};
use zr_wire::PREFACE;
use zr_wire::frame::{self, ClientFrame, ClientHello, Direction, FrameDecoder, ServerHello};

const PATIENCE: Duration = Duration::from_secs(20);

/// Minimal framing wrapper over a loopback TCP stream for scripted fleet nodes.
struct Conn {
    stream: TcpStream,
    decoder: FrameDecoder,
    buf: Vec<u8>,
    at: usize,
    len: usize,
}

impl Conn {
    fn open(stream: TcpStream, server_hello: &ServerHello) -> Option<Conn> {
        stream.set_read_timeout(Some(PATIENCE)).ok()?;
        stream.set_write_timeout(Some(PATIENCE)).ok()?;
        stream.set_nodelay(true).ok()?;
        let mut conn = Conn {
            stream,
            decoder: FrameDecoder::new(Direction::ToServer, FrameLimits::default()),
            buf: vec![0; 64 * 1024],
            at: 0,
            len: 0,
        };
        let mut opening = [0u8; 4];
        if conn.stream.read_exact(&mut opening).is_err() {
            return None;
        }
        assert_eq!(opening, PREFACE);
        let Some(ClientFrame::Ping(body)) = conn.next() else {
            return None;
        };
        ClientHello::parse(&body).expect("valid client hello");
        let mut out = Vec::new();
        frame::put_server_hello(&mut out, server_hello).unwrap();
        conn.write(&out);
        Some(conn)
    }

    fn next(&mut self) -> Option<ClientFrame> {
        loop {
            let mut input = &self.buf[self.at..self.len];
            let frame = self
                .decoder
                .decode(&mut input)
                .expect("well-formed client frame");
            self.at = self.len - input.len();
            if let Some(frame) = frame {
                return Some(ClientFrame::parse(frame).expect("decodable client frame"));
            }
            self.at = 0;
            self.len = loop {
                match self.stream.read(&mut self.buf) {
                    Ok(n) => break n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) if err.kind() == io::ErrorKind::ConnectionReset => break 0,
                    Err(_) => break 0,
                }
            };
            if self.len == 0 {
                return None;
            }
        }
    }

    fn write(&mut self, bytes: &[u8]) {
        let _ = self.stream.write_all(bytes);
    }
}

/// Truth and per-node hint overrides for one partition in the mock 7-node fleet.
#[derive(Clone)]
struct PartitionState {
    count: u64,
    epoch: u64,
    view: Option<u64>,
    leader: Option<NodeId>,
    members: Vec<NodeId>,
}

struct FleetState {
    partitioner: Partitioner,
    addrs: BTreeMap<NodeId, SocketAddr>,
    truth: Vec<PartitionState>,
    /// Optional per-`(node, partition)` table hint override (e.g., stale or
    /// leaderless tombstone right after a move).
    overrides: BTreeMap<(NodeId, PartitionId), PartitionState>,
    /// Count of client requests received by each node.
    hits: BTreeMap<NodeId, usize>,
}

impl FleetState {
    fn refusal_for(
        &self,
        partition: PartitionId,
        st: &PartitionState,
        own: bool,
        detail: &str,
    ) -> Reply {
        let members: Vec<(u16, String)> = st
            .members
            .iter()
            .map(|&n| (n, self.addrs[&n].to_string()))
            .collect();
        let mut route = RefusalRoute::default()
            .with_epoch(st.epoch)
            .with_members(members)
            .with_own(own)
            .with_count(st.count);
        if let Some(view) = st.view {
            route = route.with_view(view);
        }
        if let Some(leader) = st.leader
            && let Some(addr) = self.addrs.get(&leader)
        {
            route = route.with_address(addr.to_string());
        }
        Reply::Refused(
            Refusal::not_leader(st.leader, detail)
                .with_partition(partition)
                .with_route(route),
        )
    }

    fn handle(&mut self, node: NodeId, msg: &Message) -> Reply {
        *self.hits.entry(node).or_insert(0) += 1;
        let partition = self.partitioner.partition_of(&msg.key);
        let truth = &self.truth[partition as usize];
        if truth.leader == Some(node) {
            let pos = Position {
                partition,
                lsn: Lsn(truth.epoch * 100 + 1),
            };
            return match msg.kind {
                Kind::Query => Reply::Answer {
                    position: pos,
                    body: Bytes::from(format!("n{node}-p{partition}")),
                },
                Kind::Command => Reply::Accepted {
                    position: pos,
                    body: Bytes::from(format!("n{node}-p{partition}")),
                },
                Kind::Signal => Reply::Signalled,
                other => panic!("unexpected kind {other:?}"),
            };
        }
        if truth.members.contains(&node) {
            return self.refusal_for(partition, truth, true, "backup member");
        }
        let hint = self.overrides.get(&(node, partition)).unwrap_or(truth);
        self.refusal_for(partition, hint, false, "non-holder table")
    }
}

/// Seven-node loopback mock fleet speaking the native wire protocol with
/// `ServerHello` partition/routing metadata and code 13 TLV field blocks.
struct MockFleet {
    nodes: Vec<NodeId>,
    addrs: BTreeMap<NodeId, SocketAddr>,
    state: Arc<RwLock<FleetState>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl MockFleet {
    fn start(nodes: &[NodeId], partitions: u32) -> MockFleet {
        let mut listeners = Vec::with_capacity(nodes.len());
        let mut addrs = BTreeMap::new();
        for &n in nodes {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("local port");
            let addr = listener.local_addr().unwrap();
            addrs.insert(n, addr);
            listeners.push((n, listener));
        }

        let lists = ring(nodes, partitions, 3).expect("valid ring placement");
        let truth: Vec<PartitionState> = lists
            .into_iter()
            .map(|members| PartitionState {
                count: 0,
                epoch: 1,
                view: Some(1),
                leader: Some(members[0]),
                members,
            })
            .collect();
        let partitioner = Partitioner::with_routing_hash(partitions, RoutingHash::Hash64);
        let state = Arc::new(RwLock::new(FleetState {
            partitioner,
            addrs: addrs.clone(),
            truth,
            overrides: BTreeMap::new(),
            hits: BTreeMap::new(),
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let hello = ServerHello {
            capabilities: frame::CAPABILITIES,
            partitions: Some(u64::from(partitions)),
            routing: Some(RoutingHash::Hash64),
            cluster_id: Some(7),
            ..ServerHello::new()
        };

        let mut threads = Vec::with_capacity(listeners.len());
        for (node, listener) in listeners {
            let state = Arc::clone(&state);
            let stop = Arc::clone(&stop);
            threads.push(thread::spawn(move || {
                loop {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok((stream, _)) = listener.accept() else {
                        break;
                    };
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let Some(mut conn) = Conn::open(stream, &hello) else {
                        continue;
                    };
                    while let Some(frame) = conn.next() {
                        let mut out = Vec::new();
                        match frame {
                            ClientFrame::Message(message) => {
                                let req = message.request;
                                let reply = state.write().unwrap().handle(node, &message);
                                let max = FrameLimits::default().max_outbound();
                                frame::put_outbound(&mut out, &Outbound::new(req, reply), max)
                                    .unwrap();
                            }
                            ClientFrame::Ping(body) => frame::put_pong(&mut out, &body).unwrap(),
                            other => panic!("unexpected frame {other:?}"),
                        }
                        conn.write(&out);
                    }
                }
            }));
        }

        MockFleet {
            nodes: nodes.to_vec(),
            addrs,
            state,
            stop,
            threads,
        }
    }

    fn addr(&self, node: NodeId) -> SocketAddr {
        self.addrs[&node]
    }

    fn key_for(&self, partition: PartitionId) -> String {
        let p = self.state.read().unwrap().partitioner;
        (0u64..)
            .map(|i| format!("fleet-key-{i}"))
            .find(|k| p.partition_of(k.as_bytes()) == partition)
            .unwrap()
    }

    fn truth(&self, partition: PartitionId) -> PartitionState {
        self.state.read().unwrap().truth[partition as usize].clone()
    }

    fn total_hits(&self) -> usize {
        self.state.read().unwrap().hits.values().sum()
    }

    /// Moves `from` off `partition` onto `to`, raising `epoch` and `view`.
    /// When `stale_hint` is `Some(hint)`, installs `hint` on the retired `from`
    /// node to exercise 2-hop recovery through a staying backup or members list.
    fn move_partition(
        &self,
        partition: PartitionId,
        from: NodeId,
        to: NodeId,
        stale_mode: StaleAfterMove,
    ) {
        let mut st = self.state.write().unwrap();
        let old = st.truth[partition as usize].clone();
        let mut members = old.members.clone();
        let idx = members.iter().position(|&n| n == from).unwrap();
        members[idx] = to;
        let new_leader = if old.leader == Some(from) {
            members.iter().copied().find(|&n| n != to).unwrap()
        } else {
            old.leader.unwrap()
        };
        let staying_backup = members
            .iter()
            .copied()
            .find(|&n| n != new_leader && n != to)
            .unwrap();
        let new_epoch = old.epoch + 1;
        let new_view = old.view.unwrap_or(1) + 2;
        let updated = PartitionState {
            count: old.count,
            epoch: new_epoch,
            view: Some(new_view),
            leader: Some(new_leader),
            members: members.clone(),
        };
        st.truth[partition as usize] = updated;
        st.overrides.clear();
        match stale_mode {
            StaleAfterMove::Settled => {}
            StaleAfterMove::PointsToBackup => {
                // Retired old primary names a staying backup as leader at an
                // intermediate view; the backup's own record names the true primary.
                st.overrides.insert(
                    (from, partition),
                    PartitionState {
                        count: old.count,
                        epoch: new_epoch,
                        view: Some(new_view - 1),
                        leader: Some(staying_backup),
                        members,
                    },
                );
            }
            StaleAfterMove::MembersOnlyNoLeader => {
                // Retired old primary gives only the new member list with no leader.
                st.overrides.insert(
                    (from, partition),
                    PartitionState {
                        count: old.count,
                        epoch: new_epoch,
                        view: None,
                        leader: None,
                        members,
                    },
                );
            }
        }
    }
}

impl Drop for MockFleet {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for &n in &self.nodes {
            let _ = TcpStream::connect(self.addrs[&n]);
        }
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

#[derive(Clone, Copy)]
enum StaleAfterMove {
    Settled,
    PointsToBackup,
    MembersOnlyNoLeader,
}

/// Lightweight custom scripted server for directed refusal/drop tests.
struct CustomNode {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    seen: Arc<Mutex<Vec<Message>>>,
}

impl CustomNode {
    fn start(
        hello: ServerHello,
        mut handler: impl FnMut(&Message) -> Option<Reply> + Send + 'static,
    ) -> CustomNode {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_ref = Arc::clone(&seen);
        let thread = thread::spawn(move || {
            loop {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let Ok((stream, _)) = listener.accept() else {
                    break;
                };
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let Some(mut conn) = Conn::open(stream, &hello) else {
                    continue;
                };
                while let Some(frame) = conn.next() {
                    match frame {
                        ClientFrame::Message(message) => {
                            let req = message.request;
                            seen_ref.lock().unwrap().push(message.clone());
                            let Some(reply) = handler(&message) else {
                                // Drop connection abruptly without answering.
                                break;
                            };
                            let mut out = Vec::new();
                            let max = FrameLimits::default().max_outbound();
                            frame::put_outbound(&mut out, &Outbound::new(req, reply), max).unwrap();
                            conn.write(&out);
                        }
                        ClientFrame::Ping(body) => {
                            let mut out = Vec::new();
                            frame::put_pong(&mut out, &body).unwrap();
                            conn.write(&out);
                        }
                        other => panic!("unexpected frame {other:?}"),
                    }
                }
            }
        });
        CustomNode {
            addr,
            stop,
            thread: Some(thread),
            seen,
        }
    }

    fn seen_count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

impl Drop for CustomNode {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[test]
fn seven_node_fleet_seeded_with_one_node_reaches_every_partition_within_two_hops_and_settles_to_zero()
 {
    let nodes: Vec<NodeId> = (1..=7).collect();
    let partitions = 16u32;
    let fleet = MockFleet::start(&nodes, partitions);
    let keys: Vec<String> = (0..partitions).map(|p| fleet.key_for(p)).collect();

    for &seed in &nodes {
        let mut client = GroupClient::new(vec![fleet.addr(seed)]);
        client.set_read_timeout(Some(PATIENCE)).unwrap();

        // First request per partition: every partition reached in <= 1 hop (<= 2).
        for (p, key) in keys.iter().enumerate() {
            let p = p as u32;
            let before = client.hops();
            let reply = if p.is_multiple_of(2) {
                client.command("put", key.clone(), "v").unwrap()
            } else {
                client.query("get", key.clone(), "").unwrap()
            };
            let used = client.hops() - before;
            assert!(
                used <= 1,
                "seed {seed} partition {p}: first call took {used} hops"
            );
            let truth = fleet.truth(p);
            let expected = format!("n{}-p{p}", truth.leader.unwrap());
            match reply {
                Reply::Accepted { position, body } | Reply::Answer { position, body } => {
                    assert_eq!(position.partition, p);
                    assert_eq!(body.as_ref(), expected.as_bytes());
                }
                other => panic!("seed {seed} partition {p}: unexpected {other:?}"),
            }
            assert_eq!(client.partition_of(key.as_bytes()), Some(p));
        }

        // Settled round across all 16 partitions in round-robin order: 0 extra hops
        // and exactly 1 RPC per call across the entire 7-node fleet.
        let settled_hops = client.hops();
        let hits_before = fleet.total_hits();
        for round in 0..2 {
            for (p, key) in keys.iter().enumerate() {
                let p = p as u32;
                let reply = if (p + round).is_multiple_of(2) {
                    client.query("get", key.clone(), "").unwrap()
                } else {
                    client.command("put", key.clone(), "v2").unwrap()
                };
                assert!(
                    matches!(reply, Reply::Accepted { .. } | Reply::Answer { .. }),
                    "seed {seed} partition {p} settled round {round}: {reply:?}"
                );
                assert_eq!(
                    client.hops(),
                    settled_hops,
                    "seed {seed} partition {p} must take 0 extra hops once settled"
                );
            }
        }
        assert_eq!(
            fleet.total_hits() - hits_before,
            (partitions as usize) * 2,
            "seed {seed}: settled requests must hit primary directly without redirects"
        );
    }
}

#[test]
fn seven_node_fleet_after_partition_moves_reaches_new_primary_within_two_hops_and_resettles() {
    let nodes: Vec<NodeId> = (1..=7).collect();
    let partitions = 16u32;
    let fleet = MockFleet::start(&nodes, partitions);
    let keys: Vec<String> = (0..partitions).map(|p| fleet.key_for(p)).collect();

    // Seed with ONLY 1 node of the 7 and warm all 16 partition routes.
    let mut client = GroupClient::new(vec![fleet.addr(1)]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    for key in &keys {
        let reply = client.query("get", key.clone(), "").unwrap();
        assert!(matches!(reply, Reply::Answer { .. }));
    }

    // Move every partition off its current primary across all three post-move
    // hint regimes: settled table (1 hop), stale backup leader (2 hops), and
    // leaderless new member list (1-2 hops).
    for p in 0..partitions {
        let old = fleet.truth(p);
        let from = old.leader.unwrap();
        let to = *nodes.iter().find(|n| !old.members.contains(n)).unwrap();
        let mode = match p % 3 {
            0 => StaleAfterMove::Settled,
            1 => StaleAfterMove::PointsToBackup,
            _ => StaleAfterMove::MembersOnlyNoLeader,
        };
        fleet.move_partition(p, from, to, mode);

        let before = client.hops();
        let reply = client
            .command("put", keys[p as usize].clone(), "after-move")
            .unwrap();
        let used = client.hops() - before;
        assert!(
            used <= 2,
            "partition {p}: post-move call took {used} hops (expected <= 2)"
        );
        let truth = fleet.truth(p);
        let expected = format!("n{}-p{p}", truth.leader.unwrap());
        match reply {
            Reply::Accepted { position, body } => {
                assert_eq!(position.partition, p);
                assert_eq!(body.as_ref(), expected.as_bytes());
            }
            other => panic!("partition {p}: expected Accepted, got {other:?}"),
        }
        let learned = client.route(p).expect("route learned after move");
        assert_eq!(learned.epoch(), truth.epoch);
        assert_eq!(learned.leader(), truth.leader);
        assert_eq!(learned.members(), truth.members.as_slice());
    }

    // After resettling, a full sweep across all 16 partitions takes 0 extra hops.
    let settled = client.hops();
    for (p, key) in keys.iter().enumerate() {
        let reply = client.query("get", key.clone(), "").unwrap();
        assert!(matches!(
            reply,
            Reply::Answer {
                position: Position { partition, .. },
                ..
            } if partition == p as u32
        ));
    }
    assert_eq!(client.hops(), settled);
}

#[test]
fn stale_lower_rank_not_leader_refusal_never_regresses_fresher_route_and_own_replaces_failed_relayed()
 {
    let hello = ServerHello {
        capabilities: frame::CAPABILITIES,
        partitions: Some(8),
        routing: Some(RoutingHash::Hash64),
        cluster_id: Some(7),
        ..ServerHello::new()
    };
    let partitioner = Partitioner::with_routing_hash(8, RoutingHash::Hash64);
    let key = (0u64..)
        .map(|i| format!("rank-key-{i}"))
        .find(|k| partitioner.partition_of(k.as_bytes()) == 3)
        .unwrap();

    // Real primary (node 5) and stale decoy (node 2, should receive 0 calls).
    let n5 = CustomNode::start(hello, |_| {
        Some(Reply::Answer {
            position: Position {
                partition: 3,
                lsn: Lsn(50),
            },
            body: Bytes::from_static(b"from-n5"),
        })
    });
    let n2 = CustomNode::start(hello, |_| {
        Some(Reply::Answer {
            position: Position {
                partition: 3,
                lsn: Lsn(20),
            },
            body: Bytes::from_static(b"from-stale-n2"),
        })
    });
    let n5_addr = n5.addr;
    let n2_addr = n2.addr;

    // Seed node (node 0) sends a stale lower-epoch relayed refusal naming n2.
    let n0_mode = Arc::new(AtomicUsize::new(0));
    let n0_mode_ref = Arc::clone(&n0_mode);
    let n0 = CustomNode::start(hello, move |_| {
        let mode = n0_mode_ref.load(Ordering::Acquire);
        match mode {
            0 => {
                // Fresh own route at (count=0, epoch=4, view=2, leader=5).
                let route = RefusalRoute::default()
                    .with_address(n5_addr.to_string())
                    .with_epoch(4)
                    .with_view(2)
                    .with_members(vec![(5, n5_addr.to_string()), (2, n2_addr.to_string())])
                    .with_own(true);
                Some(Reply::Refused(
                    Refusal::not_leader(Some(5), "fresh own")
                        .with_partition(3)
                        .with_route(route),
                ))
            }
            1 => {
                // Stale lower-epoch relayed refusal naming n2.
                let route = RefusalRoute::default()
                    .with_address(n2_addr.to_string())
                    .with_epoch(1)
                    .with_view(9)
                    .with_members(vec![(2, n2_addr.to_string()), (5, n5_addr.to_string())])
                    .with_own(false);
                Some(Reply::Refused(
                    Refusal::not_leader(Some(2), "stale epoch")
                        .with_partition(3)
                        .with_route(route),
                ))
            }
            _ => {
                // Same epoch=4, lower view=1 relayed refusal naming n2.
                let route = RefusalRoute::default()
                    .with_address(n2_addr.to_string())
                    .with_epoch(4)
                    .with_view(1)
                    .with_members(vec![(2, n2_addr.to_string()), (5, n5_addr.to_string())])
                    .with_own(false);
                Some(Reply::Refused(
                    Refusal::not_leader(Some(2), "stale view")
                        .with_partition(3)
                        .with_route(route),
                ))
            }
        }
    });

    let mut client = GroupClient::new(vec![n0.addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();

    // Learn fresh (epoch=4, view=2, leader=5, own=true).
    let r = client.query("get", key.clone(), "").unwrap();
    assert!(matches!(r, Reply::Answer { body, .. } if body.as_ref() == b"from-n5"));
    assert_eq!(client.route(3).unwrap().epoch(), 4);
    assert_eq!(client.route(3).unwrap().view(), Some(2));
    assert_eq!(client.route(3).unwrap().leader(), Some(5));

    // Force calls back to stale seed n0 for both lower epoch and lower view:
    // route never regresses and stale decoy n2 receives 0 requests.
    for mode in [1usize, 2] {
        n0_mode.store(mode, Ordering::Release);
        client.set_node(0);
        let r = client.query("get", key.clone(), "").unwrap();
        assert!(matches!(r, Reply::Answer { body, .. } if body.as_ref() == b"from-n5"));
        let rt = client.route(3).unwrap();
        assert_eq!(rt.epoch(), 4);
        assert_eq!(rt.view(), Some(2));
        assert_eq!(rt.leader(), Some(5));
        assert!(rt.own());
    }
    assert_eq!(n2.seen_count(), 0, "stale decoy must never be dialed");
    drop(client);

    // Part B: Planted wrong high-epoch relayed route fails once when its named
    // leader (n6) refuses as non-holder (`own = false`); the real backup (n4)'s
    // lower-epoch `own = true` answer supersedes it and reaches real primary n5.
    let n4 = CustomNode::start(hello, move |_| {
        let route = RefusalRoute::default()
            .with_address(n5_addr.to_string())
            .with_epoch(2)
            .with_view(3)
            .with_members(vec![(5, n5_addr.to_string())])
            .with_own(true);
        Some(Reply::Refused(
            Refusal::not_leader(Some(5), "real backup own")
                .with_partition(3)
                .with_route(route),
        ))
    });
    let n4_addr = n4.addr;
    let n6 = CustomNode::start(hello, move |_| {
        // Non-holder refusing a planted wrong route, pointing to backup n4.
        let route = RefusalRoute::default()
            .with_address(n4_addr.to_string())
            .with_epoch(2)
            .with_view(1)
            .with_members(vec![(4, n4_addr.to_string()), (5, n5_addr.to_string())])
            .with_own(false);
        Some(Reply::Refused(
            Refusal::not_leader(Some(4), "do not hold partition")
                .with_partition(3)
                .with_route(route),
        ))
    });
    let n6_addr = n6.addr;

    let mut poisoned = GroupClient::new(vec![n6_addr]);
    poisoned.set_read_timeout(Some(PATIENCE)).unwrap();
    let wrong_entry = Entry::new(
        3,
        0,
        99,
        Some(1),
        Some(6),
        vec![
            Member::new(
                6,
                0,
                vec![Address::new(USE_CLIENT, &n6_addr.to_string()).unwrap()],
            )
            .unwrap(),
        ],
    )
    .unwrap();
    poisoned.update_route(&wrong_entry, false);
    assert_eq!(poisoned.route(3).unwrap().epoch(), 99);
    assert!(!poisoned.route(3).unwrap().own());

    // Call hits n6 (non-holder fails relayed route) -> hops to n4 (own=true at
    // epoch=2 replaces failed epoch=99 relayed route) -> hops to n5 (answers!).
    let r = poisoned.query("get", key.clone(), "").unwrap();
    assert!(matches!(r, Reply::Answer { body, .. } if body.as_ref() == b"from-n5"));
    assert_eq!(poisoned.hops(), 2);
    let healed = poisoned.route(3).unwrap();
    assert_eq!(healed.epoch(), 2);
    assert_eq!(healed.leader(), Some(5));
    assert!(healed.own());
}

#[test]
fn combined_moved_and_not_leader_loop_stops_at_max_hops_and_returns_last_refusal() {
    let hello = ServerHello {
        capabilities: frame::CAPABILITIES,
        partitions: Some(8),
        cluster_id: Some(7),
        ..ServerHello::new()
    };

    // Loop across 3 nodes (with learned addresses outside the 1-node seed list):
    // n0 -> NotLeader(n1) -> NotLeader(n2) -> Moved(5) -> seed n0 -> Moved(4)
    let n2 = CustomNode::start(hello, |_| {
        Some(Reply::Refused(Refusal::moved(Some(5), "loop-at-n2")))
    });
    let n2_addr = n2.addr;
    let n1 = CustomNode::start(hello, move |_| {
        let route = RefusalRoute::default()
            .with_address(n2_addr.to_string())
            .with_epoch(2)
            .with_view(1)
            .with_members(vec![(2, n2_addr.to_string())])
            .with_own(false);
        Some(Reply::Refused(
            Refusal::not_leader(Some(2), "loop-at-n1")
                .with_partition(4)
                .with_route(route),
        ))
    });
    let n1_addr = n1.addr;
    let n0_calls = Arc::new(AtomicUsize::new(0));
    let n0_calls_ref = Arc::clone(&n0_calls);
    let n0 = CustomNode::start(hello, move |_| {
        let step = n0_calls_ref.fetch_add(1, Ordering::AcqRel);
        if step.is_multiple_of(2) {
            let route = RefusalRoute::default()
                .with_address(n1_addr.to_string())
                .with_epoch(2)
                .with_view(1)
                .with_members(vec![(1, n1_addr.to_string())])
                .with_own(false);
            Some(Reply::Refused(
                Refusal::not_leader(Some(1), "loop-at-n0-nl")
                    .with_partition(4)
                    .with_route(route),
            ))
        } else {
            Some(Reply::Refused(Refusal::moved(Some(4), "loop-at-n0-moved")))
        }
    });

    // Default MAX_HOPS = 3:
    // try 0: n0 (NotLeader -> n1)
    // hop 1: n1 (NotLeader -> n2)
    // hop 2: n2 (Moved(5) -> seed n0)
    // hop 3: n0 (Moved(4) -> hop limit reached -> returns Moved(4) "loop-at-n0-moved")
    let mut client = GroupClient::new(vec![n0.addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    assert_eq!(client.max_hops(), MAX_HOPS);
    let Reply::Refused(last) = client.query("get", "k", "").unwrap() else {
        panic!("expected refusal once unified max_hops is reached");
    };
    assert_eq!(last.code, RefusalCode::Moved);
    assert_eq!(last.detail, "loop-at-n0-moved");
    assert_eq!(client.hops(), u64::from(MAX_HOPS));
    drop(client);

    // Lowering max_hops to 2 cuts at exactly 2 hops.
    n0_calls.store(0, Ordering::Release);
    let mut tighter = GroupClient::new(vec![n0.addr]);
    tighter.set_read_timeout(Some(PATIENCE)).unwrap();
    tighter.set_max_hops(2);
    let Reply::Refused(last) = tighter.query("get", "k", "").unwrap() else {
        panic!("expected refusal at max_hops = 2");
    };
    assert_eq!(last.code, RefusalCode::Moved);
    assert_eq!(last.detail, "loop-at-n2");
    assert_eq!(tighter.hops(), 2);
}

#[test]
fn non_idempotent_command_is_never_retried_after_transport_drop_while_safe_calls_follow_routes() {
    let hello = ServerHello {
        capabilities: frame::CAPABILITIES,
        partitions: Some(8),
        routing: Some(RoutingHash::Hash64),
        cluster_id: Some(7),
        ..ServerHello::new()
    };
    let partitioner = Partitioner::with_routing_hash(8, RoutingHash::Hash64);
    let key = (0u64..)
        .map(|i| format!("safety-key-{i}"))
        .find(|k| partitioner.partition_of(k.as_bytes()) == 1)
        .unwrap();

    // Part A: Transport drop after receiving a non-idempotent command returns
    // Err and never retries on the second node.
    let dropper = CustomNode::start(hello, |_| None);
    let standby = CustomNode::start(hello, |_| {
        Some(Reply::Accepted {
            position: Position {
                partition: 1,
                lsn: Lsn(1),
            },
            body: Bytes::new(),
        })
    });
    let mut client = GroupClient::new(vec![dropper.addr, standby.addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();

    let non_idem = Message::command(0, "inc", key.clone(), "1");
    assert!(!non_idem.safe_to_repeat());
    assert!(
        client.call(non_idem).is_err(),
        "transport drop must return Err"
    );
    assert_eq!(dropper.seen_count(), 1);
    assert_eq!(
        standby.seen_count(),
        0,
        "dropped non-idempotent command must never be retried"
    );
    assert_eq!(client.hops(), 0);

    // Part B: After the failed primary, the caller's next safe request goes to
    // the live standby member, not the failed primary.
    let reply = client.command("inc", key.clone(), "1").unwrap();
    assert!(matches!(reply, Reply::Accepted { .. }));
    assert_eq!(standby.seen_count(), 1);

    // Part C: Explicit NotLeader TLV refusal on a non-idempotent command is NOT
    // retried, but still populates `Routes` so the next idempotent call goes
    // straight to the primary with 0 hops.
    let primary = CustomNode::start(hello, |m| {
        let pos = Position {
            partition: 1,
            lsn: Lsn(9),
        };
        match m.kind {
            Kind::Command => Some(Reply::Accepted {
                position: pos,
                body: Bytes::from_static(b"ok"),
            }),
            Kind::Query => Some(Reply::Answer {
                position: pos,
                body: Bytes::from_static(b"ok"),
            }),
            _ => None,
        }
    });
    let primary_addr = primary.addr;
    let backup = CustomNode::start(hello, move |_| {
        let route = RefusalRoute::default()
            .with_address(primary_addr.to_string())
            .with_epoch(3)
            .with_view(2)
            .with_members(vec![(4, primary_addr.to_string())])
            .with_own(true);
        Some(Reply::Refused(
            Refusal::not_leader(Some(4), "backup")
                .with_partition(1)
                .with_route(route),
        ))
    });
    let mut client2 = GroupClient::new(vec![backup.addr]);
    client2.set_read_timeout(Some(PATIENCE)).unwrap();
    let res = client2
        .call(Message::command(0, "inc", key.clone(), "1"))
        .unwrap();
    assert!(matches!(
        res,
        Reply::Refused(Refusal {
            code: RefusalCode::NotLeader,
            ..
        })
    ));
    assert_eq!(client2.hops(), 0);
    assert_eq!(primary.seen_count(), 0);
    assert_eq!(client2.route(1).unwrap().leader(), Some(4));

    // Next idempotent call uses the learned route directly with 0 hops.
    let ok = client2
        .command_idem("inc", key.clone(), "1", IdemKey(77))
        .unwrap();
    assert!(matches!(ok, Reply::Accepted { .. }));
    assert_eq!(client2.hops(), 0);
    assert_eq!(primary.seen_count(), 1);
    assert_eq!(backup.seen_count(), 1);
}

#[test]
fn record_members_and_update_route_steer_calls_with_zero_hops() {
    let nodes: Vec<NodeId> = (1..=7).collect();
    let partitions = 8u32;
    let fleet = MockFleet::start(&nodes, partitions);
    let keys: Vec<String> = (0..partitions).map(|p| fleet.key_for(p)).collect();

    let mut client = GroupClient::new(vec![fleet.addr(1)]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    // Establish hello / partitioner on node 1 by querying partition 0 first.
    let _ = client.query("get", keys[0].clone(), "").unwrap();
    let hops_after_bootstrap = client.hops();

    // Seed remaining partitions via `record_members` and `update_route`.
    for p in 1..partitions {
        let truth = fleet.truth(p);
        let pairs: Vec<(NodeId, String)> = truth
            .members
            .iter()
            .map(|&n| (n, fleet.addr(n).to_string()))
            .collect();
        if p.is_multiple_of(2) {
            let borrowed: Vec<(NodeId, &str)> =
                pairs.iter().map(|(n, a)| (*n, a.as_str())).collect();
            client.record_members(p, truth.epoch, truth.leader, &borrowed);
        } else {
            let members = pairs
                .iter()
                .map(|(n, a)| {
                    Member::new(*n, 0, vec![Address::new(USE_CLIENT, a).unwrap()]).unwrap()
                })
                .collect();
            let entry = Entry::new(
                p,
                truth.count,
                truth.epoch,
                truth.view,
                truth.leader,
                members,
            )
            .unwrap();
            client.update_route(&entry, true);
        }
    }

    // Every pre-populated partition now reaches its primary with 0 extra hops.
    for (p, key) in keys.iter().enumerate().skip(1) {
        let reply = client.query("get", key.clone(), "").unwrap();
        let expected = format!("n{}-p{p}", fleet.truth(p as u32).leader.unwrap());
        assert!(
            matches!(reply, Reply::Answer { body, .. } if body.as_ref() == expected.as_bytes())
        );
    }
    assert_eq!(client.hops(), hops_after_bootstrap);
}

#[test]
fn legacy_not_leader_dead_leader_recovers_on_next_call() {
    // Dedicated one-shot listener for node 2 that answers one query for
    // partition 7 and then closes its socket and drops its listener.
    let n2_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let n2_addr = n2_listener.local_addr().unwrap();
    let hello = ServerHello::new();
    let n2_thread = thread::spawn(move || {
        let (stream, _) = n2_listener.accept().unwrap();
        let mut conn = Conn::open(stream, &hello).expect("client handshake");
        if let Some(ClientFrame::Message(msg)) = conn.next() {
            let mut out = Vec::new();
            let reply = Reply::Answer {
                position: Position {
                    partition: 7,
                    lsn: Lsn(1),
                },
                body: Bytes::from_static(b"from-n2"),
            };
            frame::put_outbound(
                &mut out,
                &Outbound::new(msg.request, reply),
                FrameLimits::default().max_outbound(),
            )
            .unwrap();
            conn.write(&out);
        }
        drop(conn);
        drop(n2_listener);
    });

    // Live standby node 1 serves partition 7 after node 2 shuts down.
    let n1 = CustomNode::start(hello, |_| {
        Some(Reply::Answer {
            position: Position {
                partition: 7,
                lsn: Lsn(2),
            },
            body: Bytes::from_static(b"from-n1"),
        })
    });
    // Node 0 sends a legacy hint-only `NotLeader(Some(2)).with_partition(7)`
    // (no TLV `RefusalRoute`) on the first call, then `Moved(Some(7))` once
    // node 2 has failed.
    let n0_step = Arc::new(AtomicUsize::new(0));
    let n0_step_ref = Arc::clone(&n0_step);
    let n0 = CustomNode::start(hello, move |_| {
        if n0_step_ref.fetch_add(1, Ordering::AcqRel) == 0 {
            Some(Reply::Refused(
                Refusal::not_leader(Some(2), "backup").with_partition(7),
            ))
        } else {
            Some(Reply::Refused(Refusal::moved(Some(7), "moved")))
        }
    });

    let mut client = GroupClient::new(vec![n0.addr, n1.addr, n2_addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();

    // Call 1: n0 -> legacy NotLeader(Some(2), partition=7) -> n2 answers.
    let r1 = client.query("get", "k", "").unwrap();
    assert!(matches!(r1, Reply::Answer { body, .. } if body.as_ref() == b"from-n2"));
    assert_eq!(client.hops(), 1);
    assert_eq!(client.route(7).and_then(|r| r.leader()), Some(2));
    n2_thread.join().unwrap();

    // Call 2: direct call to dead node 2 fails and marks node 2 failed in
    // `Routes` so subsequent routing does not stay wedged on node 2.
    assert!(client.query("get", "k", "").is_err());
    assert!(client.route(7).is_some_and(|r| r.stale() && r.failed()));

    // Call 3: n0 sends Moved(7); client bypasses dead node 2 and reaches live n1.
    client.set_node(0);
    let r3 = client.query("get", "k", "").unwrap();
    assert!(matches!(r3, Reply::Answer { body, .. } if body.as_ref() == b"from-n1"));
    assert_eq!(client.node(), 1);
}

#[cfg(feature = "tls")]
mod tls_redirects {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use zero_rs_client::ClientConfig;
    use zero_rs_client::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use zero_rs_client::rustls::{self, RootCertStore};

    struct Authority {
        cert: rcgen::Certificate,
        key: rcgen::KeyPair,
    }

    impl Authority {
        fn new() -> Authority {
            static MADE: AtomicU64 = AtomicU64::new(0);
            let name = format!("fleet test ca {}", MADE.fetch_add(1, Ordering::Relaxed));
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.distinguished_name = rcgen::DistinguishedName::new();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::DigitalSignature,
            ];
            let cert = params.self_signed(&key).unwrap();
            Authority { cert, key }
        }

        fn roots(&self) -> RootCertStore {
            let mut roots = RootCertStore::empty();
            roots.add(self.cert.der().clone()).unwrap();
            roots
        }

        fn server_config(&self, names: &[&str]) -> Arc<rustls::ServerConfig> {
            let key = rcgen::KeyPair::generate().unwrap();
            let dns: Vec<String> = names.iter().map(|s| (*s).to_owned()).collect();
            let mut params = rcgen::CertificateParams::new(dns).unwrap();
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
            let chain: Vec<CertificateDer<'static>> = vec![cert.der().clone()];
            let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain, key_der)
                .unwrap();
            cfg.alpn_protocols = vec![zr_wire::ALPN.to_vec()];
            Arc::new(cfg)
        }
    }

    fn tls_err(error: &io::Error) -> Option<&rustls::Error> {
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    }

    struct TlsScriptNode {
        addr: SocketAddr,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
        accepts: Arc<AtomicUsize>,
        handshakes: Arc<AtomicUsize>,
    }

    impl TlsScriptNode {
        fn start(
            tls_config: Arc<rustls::ServerConfig>,
            hello: ServerHello,
            mut handler: impl FnMut(&Message) -> Reply + Send + 'static,
        ) -> TlsScriptNode {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_flag = Arc::clone(&stop);
            let accepts = Arc::new(AtomicUsize::new(0));
            let acc_ref = Arc::clone(&accepts);
            let handshakes = Arc::new(AtomicUsize::new(0));
            let hs_ref = Arc::clone(&handshakes);
            let thread = thread::spawn(move || {
                'accept: loop {
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    acc_ref.fetch_add(1, Ordering::AcqRel);
                    let _ = stream.set_read_timeout(Some(PATIENCE));
                    let _ = stream.set_write_timeout(Some(PATIENCE));
                    let _ = stream.set_nodelay(true);
                    let Ok(mut conn) = rustls::ServerConnection::new(Arc::clone(&tls_config))
                    else {
                        continue;
                    };
                    while conn.is_handshaking() {
                        if conn.complete_io(&mut stream).is_err() {
                            continue 'accept;
                        }
                    }
                    hs_ref.fetch_add(1, Ordering::AcqRel);
                    let mut decoder =
                        FrameDecoder::new(Direction::ToServer, FrameLimits::default());
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut len = 0usize;

                    let read_more = |conn: &mut rustls::ServerConnection,
                                     stream: &mut TcpStream,
                                     buf: &mut [u8],
                                     len: &mut usize|
                     -> bool {
                        loop {
                            match conn.reader().read(&mut buf[*len..]) {
                                Ok(0) => return false,
                                Ok(n) => {
                                    *len += n;
                                    return true;
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                                Err(_) => return false,
                            }
                            match conn.read_tls(stream) {
                                Ok(0) | Err(_) => return false,
                                Ok(_) => {
                                    if conn.process_new_packets().is_err() {
                                        return false;
                                    }
                                }
                            }
                        }
                    };
                    let send_all = |conn: &mut rustls::ServerConnection,
                                    stream: &mut TcpStream,
                                    bytes: &[u8]|
                     -> bool {
                        if conn.writer().write_all(bytes).is_err() {
                            return false;
                        }
                        while conn.wants_write() {
                            if conn.write_tls(stream).is_err() {
                                return false;
                            }
                        }
                        true
                    };

                    while len < PREFACE.len() {
                        if !read_more(&mut conn, &mut stream, &mut buf, &mut len) {
                            continue 'accept;
                        }
                    }
                    if buf[..PREFACE.len()] != PREFACE {
                        continue 'accept;
                    }
                    let mut at = PREFACE.len();

                    // Read client hello and send server hello.
                    let mut got_hello = false;
                    while !got_hello {
                        let mut slice = &buf[at..len];
                        if let Ok(Some(frame)) = decoder.decode(&mut slice) {
                            at = len - slice.len();
                            if let Ok(ClientFrame::Ping(_)) = ClientFrame::parse(frame) {
                                let mut out = Vec::new();
                                frame::put_server_hello(&mut out, &hello).unwrap();
                                if !send_all(&mut conn, &mut stream, &out) {
                                    continue 'accept;
                                }
                                got_hello = true;
                            }
                        } else {
                            at = 0;
                            len = 0;
                            if !read_more(&mut conn, &mut stream, &mut buf, &mut len) {
                                continue 'accept;
                            }
                        }
                    }

                    loop {
                        let mut slice = &buf[at..len];
                        match decoder.decode(&mut slice) {
                            Ok(Some(frame)) => {
                                at = len - slice.len();
                                let Ok(parsed) = ClientFrame::parse(frame) else {
                                    break;
                                };
                                let mut out = Vec::new();
                                match parsed {
                                    ClientFrame::Message(msg) => {
                                        let req = msg.request;
                                        let reply = handler(&msg);
                                        let max = FrameLimits::default().max_outbound();
                                        frame::put_outbound(
                                            &mut out,
                                            &Outbound::new(req, reply),
                                            max,
                                        )
                                        .unwrap();
                                    }
                                    ClientFrame::Ping(body) => {
                                        frame::put_pong(&mut out, &body).unwrap();
                                    }
                                    _ => break,
                                }
                                if !send_all(&mut conn, &mut stream, &out) {
                                    break;
                                }
                            }
                            Ok(None) => {
                                at = 0;
                                len = 0;
                                if !read_more(&mut conn, &mut stream, &mut buf, &mut len) {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            });
            TlsScriptNode {
                addr,
                stop,
                thread: Some(thread),
                accepts,
                handshakes,
            }
        }
    }

    impl Drop for TlsScriptNode {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect(self.addr);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    #[test]
    fn tls_learned_redirect_without_fleet_suffix_is_rejected_without_dialing() {
        let ca = Authority::new();
        let hello = ServerHello {
            capabilities: frame::CAPABILITIES,
            partitions: Some(8),
            cluster_id: Some(7),
            ..ServerHello::new()
        };

        // Rogue plain-TCP listener that must NEVER be contacted by a TLS client.
        let rogue_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let rogue_addr = rogue_listener.local_addr().unwrap();
        let rogue_hits = Arc::new(AtomicUsize::new(0));
        let rogue_hits_ref = Arc::clone(&rogue_hits);
        let rogue_stop = Arc::new(AtomicBool::new(false));
        let rogue_stop_ref = Arc::clone(&rogue_stop);
        let rogue_thread = thread::spawn(move || {
            loop {
                let Ok((_stream, _)) = rogue_listener.accept() else {
                    break;
                };
                if rogue_stop_ref.load(Ordering::Acquire) {
                    break;
                }
                rogue_hits_ref.fetch_add(1, Ordering::AcqRel);
            }
        });

        // Trusted TLS seed ("localhost", no `n<id>.<suffix>` fleet naming)
        // returns a NotLeader redirect pointing to the unlisted rogue address.
        let seed = TlsScriptNode::start(ca.server_config(&["localhost"]), hello, move |_| {
            let route = RefusalRoute::default()
                .with_address(rogue_addr.to_string())
                .with_epoch(2)
                .with_view(1)
                .with_members(vec![(4, rogue_addr.to_string())])
                .with_own(false);
            Reply::Refused(
                Refusal::not_leader(Some(4), "unlisted target")
                    .with_partition(2)
                    .with_route(route),
            )
        });

        let mut client = GroupClient::with_tls(
            &[(seed.addr, "localhost")],
            ca.roots(),
            ClientConfig::default(),
        )
        .unwrap();
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        let reply = client.query("get", "k", "").unwrap();
        assert!(matches!(
            reply,
            Reply::Refused(Refusal {
                code: RefusalCode::NotLeader,
                ..
            })
        ));
        assert_eq!(client.hops(), 0, "untrusted learned address must not hop");
        assert_eq!(
            rogue_hits.load(Ordering::Acquire),
            0,
            "TLS client must never dial an unlisted address outside TLS trust rules"
        );

        rogue_stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(rogue_addr);
        rogue_thread.join().unwrap();
    }

    #[test]
    fn tls_fleet_suffix_redirect_accepts_verified_node_and_fails_closed_for_untrusted_wrong_name_or_plain()
     {
        let good_ca = Authority::new();
        let rogue_ca = Authority::new();
        let hello = ServerHello {
            capabilities: frame::CAPABILITIES,
            partitions: Some(8),
            cluster_id: Some(7),
            ..ServerHello::new()
        };

        // (a) Valid node 1 presenting a cert for `n1.fleet.test` signed by `good_ca`.
        let good_n1 =
            TlsScriptNode::start(good_ca.server_config(&["n1.fleet.test"]), hello, |_| {
                Reply::Answer {
                    position: Position {
                        partition: 1,
                        lsn: Lsn(1),
                    },
                    body: Bytes::from_static(b"verified-tls-n1"),
                }
            });
        // (b) Untrusted CA node 2 (`n2.fleet.test` signed by `rogue_ca`).
        let untrusted_n2 =
            TlsScriptNode::start(rogue_ca.server_config(&["n2.fleet.test"]), hello, |_| {
                Reply::Answer {
                    position: Position {
                        partition: 2,
                        lsn: Lsn(1),
                    },
                    body: Bytes::from_static(b"must-not-succeed"),
                }
            });
        // (c) Wrong-name node 3 (signed by `good_ca`, but cert is for `n9.fleet.test`).
        let wrong_name_n3 =
            TlsScriptNode::start(good_ca.server_config(&["n9.fleet.test"]), hello, |_| {
                Reply::Answer {
                    position: Position {
                        partition: 3,
                        lsn: Lsn(1),
                    },
                    body: Bytes::from_static(b"must-not-succeed"),
                }
            });
        // (d) Plain-TCP listener at node 4 (verifies no plaintext downgrade).
        let plain_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let plain_addr = plain_listener.local_addr().unwrap();
        let plain_accepts = Arc::new(AtomicUsize::new(0));
        let plain_accepts_ref = Arc::clone(&plain_accepts);
        let saw_plaintext_preface = Arc::new(AtomicBool::new(false));
        let saw_plain_ref = Arc::clone(&saw_plaintext_preface);
        let plain_stop = Arc::new(AtomicBool::new(false));
        let plain_stop_ref = Arc::clone(&plain_stop);
        let plain_thread = thread::spawn(move || {
            loop {
                let Ok((mut stream, _)) = plain_listener.accept() else {
                    break;
                };
                if plain_stop_ref.load(Ordering::Acquire) {
                    break;
                }
                plain_accepts_ref.fetch_add(1, Ordering::AcqRel);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut first = [0u8; 4];
                if stream.read_exact(&mut first).is_ok() && first == PREFACE {
                    saw_plain_ref.store(true, Ordering::Release);
                }
                // Respond with non-TLS bytes and wait for the client to drop so
                // rustls deterministically reports InvalidData rather than EOF.
                let _ = stream.write_all(b"NOT-TLS-PLAIN\r\n");
                let _ = stream.flush();
                let mut drain = [0u8; 64];
                let _ = stream.read(&mut drain);
            }
        });

        let targets = [
            (1u16, good_n1.addr, 1u32),
            (2u16, untrusted_n2.addr, 2u32),
            (3u16, wrong_name_n3.addr, 3u32),
            (4u16, plain_addr, 4u32),
        ];
        let mode = Arc::new(AtomicUsize::new(0));
        let mode_ref = Arc::clone(&mode);
        let seed_n0 = TlsScriptNode::start(
            good_ca.server_config(&["n0.fleet.test"]),
            hello,
            move |_| {
                let (node, addr, partition) = targets[mode_ref.load(Ordering::Acquire)];
                let route = RefusalRoute::default()
                    .with_address(addr.to_string())
                    .with_epoch(2)
                    .with_view(1)
                    .with_members(vec![(node, addr.to_string())])
                    .with_own(true);
                Reply::Refused(
                    Refusal::not_leader(Some(node), "redirect")
                        .with_partition(partition)
                        .with_route(route),
                )
            },
        );

        let mut client = GroupClient::with_tls(
            &[(seed_n0.addr, "n0.fleet.test")],
            good_ca.roots(),
            ClientConfig::default(),
        )
        .unwrap();
        client.set_read_timeout(Some(PATIENCE)).unwrap();

        // (a) Untrusted CA fails closed with InvalidCertificate and bars the
        // address so a re-query takes 0 extra hops and 0 extra TCP accepts.
        mode.store(1, Ordering::Release);
        client.set_node(0);
        let err = client.query("get", "k", "").unwrap_err();
        assert!(
            matches!(tls_err(&err), Some(rustls::Error::InvalidCertificate(_))),
            "expected untrusted cert rejection, got {err:?}"
        );
        let hops_after_untrusted = client.hops();
        let accepts_after_untrusted = untrusted_n2.accepts.load(Ordering::Acquire);
        assert_eq!(accepts_after_untrusted, 1);
        client.set_node(0);
        let retry = client.query("get", "k", "").unwrap();
        assert!(matches!(
            retry,
            Reply::Refused(Refusal {
                code: RefusalCode::NotLeader,
                ..
            })
        ));
        assert_eq!(client.hops(), hops_after_untrusted);
        assert_eq!(
            untrusted_n2.accepts.load(Ordering::Acquire),
            accepts_after_untrusted,
            "barred untrusted TLS address must not be re-dialed"
        );

        // (b) Wrong certificate name fails closed and bars the address.
        mode.store(2, Ordering::Release);
        client.set_node(0);
        let err = client.query("get", "k", "").unwrap_err();
        assert!(
            matches!(tls_err(&err), Some(rustls::Error::InvalidCertificate(_))),
            "expected wrong-name cert rejection, got {err:?}"
        );
        let hops_after_wrong = client.hops();
        let accepts_after_wrong = wrong_name_n3.accepts.load(Ordering::Acquire);
        assert_eq!(accepts_after_wrong, 1);
        client.set_node(0);
        let retry = client.query("get", "k", "").unwrap();
        assert!(matches!(
            retry,
            Reply::Refused(Refusal {
                code: RefusalCode::NotLeader,
                ..
            })
        ));
        assert_eq!(client.hops(), hops_after_wrong);
        assert_eq!(
            wrong_name_n3.accepts.load(Ordering::Acquire),
            accepts_after_wrong,
            "barred wrong-name TLS address must not be re-dialed"
        );

        // (c) Plain-TCP redirect fails closed without sending plaintext preface
        // and bars the address from future dials.
        mode.store(3, Ordering::Release);
        client.set_node(0);
        let err = client.query("get", "k", "").unwrap_err();
        assert!(
            err.kind() == io::ErrorKind::InvalidData || tls_err(&err).is_some(),
            "expected TLS failure on plain-TCP target, got {err:?}"
        );
        assert!(
            !saw_plaintext_preface.load(Ordering::Acquire),
            "TLS client must never downgrade a learned redirect to plain TCP"
        );
        let hops_after_plain = client.hops();
        let accepts_after_plain = plain_accepts.load(Ordering::Acquire);
        assert_eq!(accepts_after_plain, 1);
        client.set_node(0);
        let retry = client.query("get", "k", "").unwrap();
        assert!(matches!(
            retry,
            Reply::Refused(Refusal {
                code: RefusalCode::NotLeader,
                ..
            })
        ));
        assert_eq!(client.hops(), hops_after_plain);
        assert_eq!(
            plain_accepts.load(Ordering::Acquire),
            accepts_after_plain,
            "barred plain-TCP redirect address must not be re-dialed"
        );

        // (d) Barring the three bad redirect targets does not affect a valid
        // fleet-suffix TLS redirect, which succeeds in 1 hop.
        mode.store(0, Ordering::Release);
        client.set_node(0);
        let hops_before_valid = client.hops();
        let ok = client.query("get", "k", "").unwrap();
        assert!(matches!(ok, Reply::Answer { body, .. } if body.as_ref() == b"verified-tls-n1"));
        assert_eq!(client.hops(), hops_before_valid + 1);
        assert_eq!(good_n1.handshakes.load(Ordering::Acquire), 1);

        plain_stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(plain_addr);
        plain_thread.join().unwrap();
    }
}

#[test]
fn unpinned_group_client_never_dials_learned_redirect_and_rejects_unformatted_after_pin() {
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_ref = Arc::clone(&target_hits);
    let unformatted_hello = ServerHello {
        capabilities: frame::CAPABILITIES,
        partitions: Some(4),
        cluster_id: None,
        ..ServerHello::new()
    };
    let learned_target = CustomNode::start(unformatted_hello, move |_| {
        target_hits_ref.fetch_add(1, Ordering::AcqRel);
        Some(Reply::Answer {
            position: Position {
                partition: 1,
                lsn: Lsn(1),
            },
            body: Bytes::from_static(b"must-not-be-dialed"),
        })
    });
    let learned_addr = learned_target.addr;

    // Unformatted seed (`cluster_id: None`) returns a NotLeader redirect naming
    // `learned_addr`: because no `cluster_id` is pinned yet, `learned_addr` is
    // never dialed.
    let unformatted_seed = CustomNode::start(unformatted_hello, move |_| {
        let route = RefusalRoute::default()
            .with_address(learned_addr.to_string())
            .with_epoch(1)
            .with_view(1)
            .with_members(vec![(2, learned_addr.to_string())])
            .with_own(false);
        Some(Reply::Refused(
            Refusal::not_leader(Some(2), "unformatted redirect")
                .with_partition(1)
                .with_route(route),
        ))
    });
    let mut unpinned = GroupClient::new(vec![unformatted_seed.addr]);
    unpinned.set_read_timeout(Some(PATIENCE)).unwrap();
    let reply = unpinned.query("get", "k", "").unwrap();
    assert!(matches!(
        reply,
        Reply::Refused(Refusal {
            code: RefusalCode::NotLeader,
            ..
        })
    ));
    assert_eq!(unpinned.hops(), 0);
    assert_eq!(target_hits.load(Ordering::Acquire), 0);

    // Once pinned to `cluster_id = 77`, a learned target that reports
    // `cluster_id: None` fails closed before any message is sent.
    let formatted_seed = CustomNode::start(
        ServerHello {
            cluster_id: Some(77),
            ..unformatted_hello
        },
        move |_| {
            let route = RefusalRoute::default()
                .with_address(learned_addr.to_string())
                .with_epoch(1)
                .with_view(1)
                .with_members(vec![(2, learned_addr.to_string())])
                .with_own(false);
            Some(Reply::Refused(
                Refusal::not_leader(Some(2), "redirect to unformatted")
                    .with_partition(1)
                    .with_route(route),
            ))
        },
    );
    let mut pinned = GroupClient::new(vec![formatted_seed.addr]);
    pinned.set_read_timeout(Some(PATIENCE)).unwrap();
    let err = pinned
        .query("get", "k", "")
        .expect_err("unformatted learned target must fail after cluster_id is pinned");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("77") && err.to_string().contains("none"));
    assert_eq!(target_hits.load(Ordering::Acquire), 0);
}
