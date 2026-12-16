//! Integration tests for per-partition leader attachment in [`GroupClient`].
//!
//! Verifies:
//! 1. After `NotLeader`, a safe-to-repeat request attaches at the named leader
//!    and re-sends once, while a non-idempotent command or signal is not
//!    silently repeated.
//! 2. Changing the leader of one partition closes and re-attaches only that
//!    partition's connection, leaving every other partition's attached
//!    connection untouched (even when both partitions shared the same node or
//!    use learned fleet addresses).
//! 3. Clean fallback when a server omits `CAP_AFFINE` or refuses `ATTACH`
//!    (with exponential cooldown), ordinary-connection routing for oversized
//!    requests and blobs, and transparent recreation after server idle close.
//! 4. End-to-end TLS partition attachment over a real HTTPS server,
//!    learned TLS fleet leader moves, fail-closed barring of bad targets, and
//!    `NodeId` identity re-verification on reused addresses (when feature `tls`
//!    is enabled).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_client::{
    Client, DEFAULT_ATTACH_BACKOFF, FrameLimits, GroupClient, Kind, Lsn, MAX_ATTACH_BACKOFF,
    Message, Outbound, PartitionId, Partitioner, Position, Refusal, RefusalCode, RefusalRoute,
    Reply,
};
use zr_blob::MemBlobStore;
use zr_core::placement::NodeId;
use zr_core::{RoutingHash, RoutingSeed};
use zr_runtime::{GroupConfig, Handle, LinkConfig, ReplicaConfig, Runtime, TcpLinks};
use zr_server::{Protocol, Server, ServerConfig};
use zr_testkit::Ledger;
use zr_wire::PREFACE;
use zr_wire::frame::{
    self, Attached, ClientFrame, ClientHello, Direction, FrameDecoder, ServerHello,
};

const PATIENCE: Duration = Duration::from_secs(20);
const TICK: Duration = Duration::from_millis(5);
const MS: u64 = 1_000_000;
const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes(*b"grp-affine-seed1");

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn until(what: &str, mut cond: impl FnMut() -> bool) {
    let stop = Instant::now() + PATIENCE;
    while !cond() {
        assert!(Instant::now() < stop, "timed out waiting for {what}");
        thread::sleep(TICK);
    }
}

fn number(body: &[u8]) -> u64 {
    std::str::from_utf8(body).unwrap().parse().unwrap()
}

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

fn key_for_handle(handle: &Handle<Ledger>, target: PartitionId) -> String {
    for i in 0..100_000u32 {
        let key = format!("acct-{i}");
        if handle.partition_of(key.as_bytes()) == target {
            return key;
        }
    }
    panic!("could not find routing key for partition {target}");
}

fn key_for_partitioner(partitioner: Partitioner, target: PartitionId) -> String {
    for i in 0..100_000u32 {
        let key = format!("fleet-{i}");
        if partitioner.partition_of(key.as_bytes()) == target {
            return key;
        }
    }
    panic!("could not find routing key for partition {target}");
}

// ---------------------------------------------------------------------------
// Recording TCP proxy (per-connection frame & EOF tracking)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum SeenFrame {
    Hello,
    Ping,
    Attach(PartitionId),
    Message {
        kind: Kind,
        name: String,
        key: String,
        payload_len: usize,
    },
    MessageBatch {
        max_payload_len: usize,
    },
    StoreBlob {
        len: usize,
    },
    LoadBlob,
}

struct ProxyShared {
    upstream: SocketAddr,
    accepted: AtomicUsize,
    conn_server_eofs: Mutex<Vec<bool>>,
    conns: Mutex<Vec<Vec<SeenFrame>>>,
    stop: AtomicBool,
}

struct RecordingProxy {
    addr: SocketAddr,
    shared: Arc<ProxyShared>,
    accept_thread: Option<JoinHandle<()>>,
}

impl RecordingProxy {
    fn start(upstream: SocketAddr) -> RecordingProxy {
        let listener = TcpListener::bind(local()).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::new(ProxyShared {
            upstream,
            accepted: AtomicUsize::new(0),
            conn_server_eofs: Mutex::new(Vec::new()),
            conns: Mutex::new(Vec::new()),
            stop: AtomicBool::new(false),
        });
        let accepting = Arc::clone(&shared);
        let accept_thread = thread::spawn(move || {
            let mut workers = Vec::new();
            while !accepting.stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let conn_idx = accepting.accepted.fetch_add(1, Ordering::SeqCst);
                        {
                            let mut conns = lock(&accepting.conns);
                            if conns.len() <= conn_idx {
                                conns.resize_with(conn_idx + 1, Vec::new);
                            }
                        }
                        {
                            let mut eofs = lock(&accepting.conn_server_eofs);
                            if eofs.len() <= conn_idx {
                                eofs.resize(conn_idx + 1, false);
                            }
                        }
                        let shared = Arc::clone(&accepting);
                        workers.push(thread::spawn(move || proxy_link(conn_idx, client, shared)));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => panic!("proxy accept error: {e}"),
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });
        RecordingProxy {
            addr,
            shared,
            accept_thread: Some(accept_thread),
        }
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn accepted(&self) -> usize {
        self.shared.accepted.load(Ordering::SeqCst)
    }

    fn snapshot(&self) -> Vec<Vec<SeenFrame>> {
        lock(&self.shared.conns).clone()
    }

    fn attach_count(&self) -> usize {
        self.snapshot()
            .iter()
            .flatten()
            .filter(|f| matches!(f, SeenFrame::Attach(_)))
            .count()
    }

    fn attach_frames_for(&self, partition: PartitionId) -> usize {
        self.snapshot()
            .iter()
            .flatten()
            .filter(|f| **f == SeenFrame::Attach(partition))
            .count()
    }

    fn attached_conn_eof(&self, partition: PartitionId, occurrence: usize) -> bool {
        let conns = lock(&self.shared.conns);
        let eofs = lock(&self.shared.conn_server_eofs);
        conns
            .iter()
            .enumerate()
            .filter(|(_, frames)| frames.contains(&SeenFrame::Attach(partition)))
            .nth(occurrence)
            .is_some_and(|(idx, _)| eofs.get(idx).copied().unwrap_or(false))
    }
}

impl Drop for RecordingProxy {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.accept_thread.take() {
            let _ = t.join();
        }
    }
}

fn proxy_link(conn_idx: usize, client: TcpStream, shared: Arc<ProxyShared>) {
    let Ok(server) = TcpStream::connect(shared.upstream) else {
        return;
    };
    let (client_in, server_out) = (client.try_clone().unwrap(), server.try_clone().unwrap());
    let up = {
        let shared = Arc::clone(&shared);
        thread::spawn(move || proxy_pump(conn_idx, client_in, server_out, &shared, true))
    };
    proxy_pump(conn_idx, server, client, &shared, false);
    let _ = up.join();
}

fn decode_seen(frame: frame::Frame) -> SeenFrame {
    match frame.kind {
        frame::PING => {
            if ClientHello::parse(&frame.body).is_some() {
                SeenFrame::Hello
            } else {
                SeenFrame::Ping
            }
        }
        frame::ATTACH => match ClientFrame::parse(frame).expect("valid ATTACH frame") {
            ClientFrame::Attach { partition } => SeenFrame::Attach(partition),
            other => panic!("unexpected attach frame: {other:?}"),
        },
        frame::MESSAGE => {
            let msg = zr_gateway::codec::decode_message_promised(&frame.body)
                .expect("valid MESSAGE frame");
            SeenFrame::Message {
                kind: msg.kind,
                name: String::from_utf8_lossy(&msg.name).into_owned(),
                key: String::from_utf8_lossy(&msg.key).into_owned(),
                payload_len: msg.payload.len(),
            }
        }
        frame::MESSAGE_BATCH => match ClientFrame::parse(frame).expect("valid MESSAGE_BATCH frame")
        {
            ClientFrame::MessageBatch { messages, .. } => {
                let max_payload_len = messages.iter().map(|m| m.payload.len()).max().unwrap_or(0);
                SeenFrame::MessageBatch { max_payload_len }
            }
            other => panic!("unexpected batch frame: {other:?}"),
        },
        frame::STORE_BLOB => match ClientFrame::parse(frame).expect("valid STORE_BLOB frame") {
            ClientFrame::StoreBlob { data, .. } => SeenFrame::StoreBlob { len: data.len() },
            other => panic!("unexpected store blob: {other:?}"),
        },
        frame::LOAD_BLOB => SeenFrame::LoadBlob,
        other => panic!("unexpected client frame kind {other}"),
    }
}

fn proxy_pump(
    conn_idx: usize,
    mut from: TcpStream,
    mut to: TcpStream,
    shared: &ProxyShared,
    up: bool,
) {
    from.set_read_timeout(Some(TICK)).unwrap();
    let mut decoder = FrameDecoder::new(Direction::ToServer, FrameLimits::default());
    let mut preface = PREFACE.len();
    let mut buf = vec![0u8; 64 * 1024];
    while !shared.stop.load(Ordering::SeqCst) {
        let n = match from.read(&mut buf) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => 0,
        };
        if n == 0 {
            let _ = to.shutdown(Shutdown::Write);
            if !up {
                lock(&shared.conn_server_eofs)[conn_idx] = true;
            }
            return;
        }
        if up {
            let mut input = &buf[..n];
            let skip = preface.min(input.len());
            input = &input[skip..];
            preface -= skip;
            while let Some(frame) = decoder
                .decode(&mut input)
                .expect("well-formed client frame")
            {
                let seen = decode_seen(frame);
                lock(&shared.conns)[conn_idx].push(seen);
            }
        }
        if to.write_all(&buf[..n]).is_err() {
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Real 3-node replication group helper
// ---------------------------------------------------------------------------

struct LiveNode {
    server: Server,
    runtime: Runtime<Ledger>,
}

impl LiveNode {
    fn stop(self) {
        self.server.shutdown();
        self.runtime.shutdown();
    }
}

fn start_real_group(
    partitions: u32,
    with_blobs: bool,
    configure: impl Fn(&mut ServerConfig),
) -> (Vec<LiveNode>, Vec<SocketAddr>) {
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind(local()).unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut nodes = Vec::with_capacity(3);
    let mut addrs = Vec::with_capacity(3);
    for (me, listener) in listeners.into_iter().enumerate() {
        let me = me as u16;
        let links = TcpLinks::new(me, listener, peers.clone(), LinkConfig::default()).unwrap();
        let mut cfg = GroupConfig::new(7, me, 3, GROUP_SEED);
        cfg.new_group = true;
        cfg.tune = quick;
        let mut builder = Runtime::builder(Ledger)
            .partitions(partitions)
            .memory()
            .group(cfg, Arc::new(links));
        if with_blobs {
            builder = builder.blobs(MemBlobStore::new());
        }
        let runtime = builder.start().unwrap();
        let server = Server::builder(&runtime)
            .configure(|c| {
                c.edges = 1;
                configure(c);
            })
            .listen(Protocol::Native, local())
            .tell_routing(0)
            .start()
            .unwrap();
        addrs.push(server.addr(Protocol::Native).unwrap());
        nodes.push(LiveNode { server, runtime });
    }
    (nodes, addrs)
}

fn wait_primary(addrs: &[SocketAddr], key: &str) -> usize {
    let stop = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < stop, "no primary answered for {key}");
        for (idx, &addr) in addrs.iter().enumerate() {
            let Ok(mut client) = Client::connect(addr) else {
                continue;
            };
            if let Ok(Reply::Answer { .. }) = client.query("balance", key.to_owned(), "") {
                return idx;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
}

// ---------------------------------------------------------------------------
// Controllable 3-node CAP_AFFINE mock fleet with per-connection socket IDs
// ---------------------------------------------------------------------------

struct MockConn {
    stream: TcpStream,
    decoder: FrameDecoder,
    buf: Vec<u8>,
    at: usize,
    len: usize,
}

impl MockConn {
    fn open(stream: TcpStream, hello: &ServerHello, stop: &AtomicBool) -> Option<MockConn> {
        stream.set_read_timeout(Some(TICK)).ok()?;
        stream.set_write_timeout(Some(PATIENCE)).ok()?;
        stream.set_nodelay(true).ok()?;
        let mut conn = MockConn {
            stream,
            decoder: FrameDecoder::new(Direction::ToServer, FrameLimits::default()),
            buf: vec![0u8; 64 * 1024],
            at: 0,
            len: 0,
        };
        let mut opening = [0u8; 4];
        let mut read = 0;
        let deadline = Instant::now() + PATIENCE;
        while read < opening.len() {
            if stop.load(Ordering::Acquire) {
                return None;
            }
            match conn.stream.read(&mut opening[read..]) {
                Ok(0) => return None,
                Ok(n) => read += n,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    if Instant::now() >= deadline {
                        return None;
                    }
                }
                Err(_) => return None,
            }
        }
        assert_eq!(opening, PREFACE);
        let Some(ClientFrame::Ping(body)) = conn.next(stop) else {
            return None;
        };
        ClientHello::parse(&body).expect("valid client hello");
        let mut out = Vec::new();
        frame::put_server_hello(&mut out, hello).unwrap();
        conn.write(&out);
        Some(conn)
    }

    fn next(&mut self, stop: &AtomicBool) -> Option<ClientFrame> {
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
                if stop.load(Ordering::Acquire) {
                    return None;
                }
                match self.stream.read(&mut self.buf) {
                    Ok(n) => break n,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) => {}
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

#[derive(Clone)]
struct PartTruth {
    epoch: u64,
    view: u64,
    leader: NodeId,
    members: Vec<NodeId>,
}

#[derive(Clone, Debug)]
struct HandledReq {
    node: NodeId,
    conn_id: usize,
    attached_partition: Option<PartitionId>,
    partition: PartitionId,
}

struct MockFleetState {
    partitioner: Partitioner,
    addrs: BTreeMap<NodeId, SocketAddr>,
    truth: Vec<PartTruth>,
    next_conn_id: usize,
    accepted: BTreeMap<NodeId, usize>,
    attaches: BTreeMap<(NodeId, PartitionId), usize>,
    closed_conns: BTreeSet<usize>,
    handled: Vec<HandledReq>,
}

impl MockFleetState {
    fn handle(
        &mut self,
        node: NodeId,
        conn_id: usize,
        attached_partition: Option<PartitionId>,
        msg: &Message,
    ) -> Reply {
        let partition = self.partitioner.partition_of(&msg.key);
        self.handled.push(HandledReq {
            node,
            conn_id,
            attached_partition,
            partition,
        });
        let truth = &self.truth[partition as usize];
        if truth.leader == node {
            let pos = Position {
                partition,
                lsn: Lsn(truth.epoch * 100 + truth.view),
            };
            let body = Bytes::from(format!("n{node}-p{partition}-c{conn_id}"));
            return match msg.kind {
                Kind::Query => Reply::Answer {
                    position: pos,
                    body,
                },
                Kind::Command => Reply::Accepted {
                    position: pos,
                    body,
                },
                Kind::Signal => Reply::Signalled,
                other => panic!("unexpected kind {other:?}"),
            };
        }
        let members: Vec<(u16, String)> = truth
            .members
            .iter()
            .map(|&n| (n, self.addrs[&n].to_string()))
            .collect();
        let route = RefusalRoute::default()
            .with_epoch(truth.epoch)
            .with_view(truth.view)
            .with_members(members)
            .with_own(truth.members.contains(&node))
            .with_address(self.addrs[&truth.leader].to_string());
        Reply::Refused(
            Refusal::not_leader(Some(truth.leader), "not primary")
                .with_partition(partition)
                .with_route(route),
        )
    }
}

struct MockAffineFleet {
    addrs: BTreeMap<NodeId, SocketAddr>,
    state: Arc<RwLock<MockFleetState>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl MockAffineFleet {
    fn start(leaders: &[NodeId]) -> MockAffineFleet {
        let nodes = [0u16, 1, 2];
        let mut listeners = Vec::with_capacity(nodes.len());
        let mut addrs = BTreeMap::new();
        for n in nodes {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            addrs.insert(n, listener.local_addr().unwrap());
            listeners.push((n, listener));
        }
        let partitions = leaders.len() as u32;
        let truth = leaders
            .iter()
            .map(|&leader| PartTruth {
                epoch: 1,
                view: 1,
                leader,
                members: nodes.to_vec(),
            })
            .collect();
        let partitioner = Partitioner::with_routing_hash(partitions, RoutingHash::Hash64);
        let state = Arc::new(RwLock::new(MockFleetState {
            partitioner,
            addrs: addrs.clone(),
            truth,
            next_conn_id: 1,
            accepted: BTreeMap::new(),
            attaches: BTreeMap::new(),
            closed_conns: BTreeSet::new(),
            handled: Vec::new(),
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let hello = ServerHello {
            capabilities: frame::CAPABILITIES | frame::CAP_AFFINE,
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
                let mut workers = Vec::new();
                while !stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let conn_id = {
                                let mut st = state.write().unwrap();
                                let id = st.next_conn_id;
                                st.next_conn_id += 1;
                                *st.accepted.entry(node).or_insert(0) += 1;
                                id
                            };
                            let state = Arc::clone(&state);
                            let stop = Arc::clone(&stop);
                            workers.push(thread::spawn(move || {
                                if let Some(mut conn) = MockConn::open(stream, &hello, &stop) {
                                    let mut attached_partition = None;
                                    while let Some(frame) = conn.next(&stop) {
                                        let mut out = Vec::new();
                                        match frame {
                                            ClientFrame::Attach { partition } => {
                                                attached_partition = Some(partition);
                                                *state
                                                    .write()
                                                    .unwrap()
                                                    .attaches
                                                    .entry((node, partition))
                                                    .or_insert(0) += 1;
                                                let limits = FrameLimits::default().attached(1024);
                                                let ans = Attached::ok(partition, limits);
                                                frame::put_attached(&mut out, &ans).unwrap();
                                            }
                                            ClientFrame::Message(message) => {
                                                let req = message.request;
                                                let reply = state.write().unwrap().handle(
                                                    node,
                                                    conn_id,
                                                    attached_partition,
                                                    &message,
                                                );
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
                                            other => panic!("unexpected frame {other:?}"),
                                        }
                                        conn.write(&out);
                                    }
                                }
                                state.write().unwrap().closed_conns.insert(conn_id);
                            }));
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
                for w in workers {
                    let _ = w.join();
                }
            }));
        }

        MockAffineFleet {
            addrs,
            state,
            stop,
            threads,
        }
    }

    fn addrs(&self) -> Vec<SocketAddr> {
        vec![self.addrs[&0], self.addrs[&1], self.addrs[&2]]
    }

    fn addr(&self, node: NodeId) -> SocketAddr {
        self.addrs[&node]
    }

    fn partitioner(&self) -> Partitioner {
        self.state.read().unwrap().partitioner
    }

    fn set_leader(&self, partition: PartitionId, new_leader: NodeId) {
        let mut st = self.state.write().unwrap();
        let entry = &mut st.truth[partition as usize];
        entry.leader = new_leader;
        entry.view += 1;
    }

    fn accepted(&self, node: NodeId) -> usize {
        self.state
            .read()
            .unwrap()
            .accepted
            .get(&node)
            .copied()
            .unwrap_or(0)
    }

    fn attaches(&self, node: NodeId, partition: PartitionId) -> usize {
        self.state
            .read()
            .unwrap()
            .attaches
            .get(&(node, partition))
            .copied()
            .unwrap_or(0)
    }

    fn is_closed(&self, conn_id: usize) -> bool {
        self.state.read().unwrap().closed_conns.contains(&conn_id)
    }

    fn last_handled_for(&self, partition: PartitionId) -> HandledReq {
        self.state
            .read()
            .unwrap()
            .handled
            .iter()
            .rev()
            .find(|h| h.partition == partition)
            .cloned()
            .unwrap_or_else(|| panic!("no handled request for partition {partition}"))
    }

    fn handled_count_at(&self, node: NodeId, partition: PartitionId) -> usize {
        self.state
            .read()
            .unwrap()
            .handled
            .iter()
            .filter(|h| h.node == node && h.partition == partition)
            .count()
    }
}

impl Drop for MockAffineFleet {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

/// Minimal plain-TCP native node that advertises `hello` and redirects every
/// incoming request with the `Reply` returned by `handler`.
struct PlainRedirectNode {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PlainRedirectNode {
    fn start(
        hello: ServerHello,
        handler: impl Fn(&Message) -> Reply + Send + Sync + 'static,
    ) -> PlainRedirectNode {
        let listener = TcpListener::bind(local()).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_ref = Arc::clone(&stop);
        let handler = Arc::new(handler);
        let thread = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_ref.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let stop_w = Arc::clone(&stop_ref);
                        let handler_w = Arc::clone(&handler);
                        workers.push(thread::spawn(move || {
                            if let Some(mut conn) = MockConn::open(stream, &hello, &stop_w) {
                                while let Some(frame) = conn.next(&stop_w) {
                                    let mut out = Vec::new();
                                    match frame {
                                        ClientFrame::Attach { partition } => {
                                            let ans = Attached::refused(
                                                partition,
                                                RefusalCode::NotLeader,
                                            );
                                            frame::put_attached(&mut out, &ans).unwrap();
                                            conn.write(&out);
                                        }
                                        ClientFrame::Message(msg) => {
                                            let req = msg.request;
                                            let reply = handler_w(&msg);
                                            let max = FrameLimits::default().max_outbound();
                                            frame::put_outbound(
                                                &mut out,
                                                &Outbound::new(req, reply),
                                                max,
                                            )
                                            .unwrap();
                                            conn.write(&out);
                                        }
                                        ClientFrame::Ping(body) => {
                                            frame::put_pong(&mut out, &body).unwrap();
                                            conn.write(&out);
                                        }
                                        _ => break,
                                    }
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });
        PlainRedirectNode {
            addr,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for PlainRedirectNode {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

// ---------------------------------------------------------------------------
// Required Design §11 Test #1
// ---------------------------------------------------------------------------

#[test]
fn after_not_leader_the_client_attaches_at_the_node_named_and_sends_once_more() {
    // Node 1 is a real 2-partition `zr_server` + `zr_runtime` with
    // `attach_to_partitions = true` behind a recording proxy; node 0 is a
    // `CAP_AFFINE` backup behind its own recording proxy that redirects every
    // partition to node 1 via `NotLeader`.
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let key0 = key_for_handle(&handle, 0);
    let key1 = key_for_handle(&handle, 1);
    let hello = ServerHello {
        capabilities: frame::CAPABILITIES | frame::CAP_AFFINE,
        partitions: Some(u64::from(handle.partitions())),
        routing: Some(handle.routing_hash()),
        ..ServerHello::new()
    };
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .listen(Protocol::Native, local())
        .tell_routing(0)
        .start()
        .unwrap();
    let proxy_leader = RecordingProxy::start(server.addr(Protocol::Native).unwrap());
    let leader_proxy_addr = proxy_leader.addr();

    let h_redir = handle.clone();
    let backup = PlainRedirectNode::start(hello, move |msg| {
        let p = h_redir.partition_of(&msg.key);
        let route = RefusalRoute::default()
            .with_epoch(1)
            .with_view(1)
            .with_members(vec![(1, leader_proxy_addr.to_string())])
            .with_own(true)
            .with_address(leader_proxy_addr.to_string());
        Reply::Refused(
            Refusal::not_leader(Some(1), "not primary")
                .with_partition(p)
                .with_route(route),
        )
    });
    let proxy_backup = RecordingProxy::start(backup.addr);
    let proxy_addrs = vec![proxy_backup.addr(), proxy_leader.addr()];
    let backup0 = 0usize;
    let leader0 = 1usize;

    // 1. Safe-to-repeat keyed command starting at a backup hits NotLeader,
    //    attaches partition 0 at the named leader, and re-sends once.
    let mut client = GroupClient::new(proxy_addrs.clone());
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    client.set_affine(true);
    client.set_node(backup0);

    let r0 = client.command("deposit", key0.clone(), "10").unwrap();
    assert!(
        matches!(&r0, Reply::Accepted { position, body } if position.partition == 0 && number(body) == 10),
        "{r0:?}"
    );
    assert_eq!(client.hops(), 1, "expected exactly one hop to leader");
    assert!(client.is_attached(0));
    assert_eq!(client.attached_addr(0), Some(proxy_addrs[leader0]));
    assert_eq!(
        proxy_backup.attach_frames_for(0),
        0,
        "backup must never receive ATTACH(0)"
    );
    assert_eq!(
        proxy_leader.attach_frames_for(0),
        1,
        "named leader must receive exactly one ATTACH(0)"
    );

    // Verify exact wire order on leader0's attached connection:
    // HELLO -> ATTACH(0) -> re-sent deposit Message.
    let leader0_conns = proxy_leader.snapshot();
    let att_conn = leader0_conns
        .iter()
        .find(|frames| frames.contains(&SeenFrame::Attach(0)))
        .expect("leader0 must have a connection carrying ATTACH(0)");
    assert!(att_conn.len() >= 3, "{att_conn:?}");
    assert_eq!(att_conn[0], SeenFrame::Hello, "{att_conn:?}");
    assert_eq!(att_conn[1], SeenFrame::Attach(0), "{att_conn:?}");
    assert!(
        matches!(
            &att_conn[2],
            SeenFrame::Message {
                kind: Kind::Command,
                name,
                key,
                ..
            } if name == "deposit" && key == &key0
        ),
        "re-sent deposit must follow ATTACH(0): {att_conn:?}"
    );

    // Subsequent commands on partition 0 run directly on leader0's attached
    // connection with 0 hops, 0 edge/partition hand-offs, and 0 edge wake-ups.
    let hops_before = client.hops();
    let before = handle.path_counts(0);
    for _ in 0..5 {
        let r = client.command("deposit", key0.clone(), "1").unwrap();
        assert!(
            matches!(r, Reply::Accepted { position, .. } if position.partition == 0),
            "{r:?}"
        );
    }
    let after = handle.path_counts(0);
    assert_eq!(client.hops(), hops_before);
    assert_eq!(
        after.total_handoffs() - before.total_handoffs(),
        0,
        "attached commands on leader0 must incur 0 edge<->partition hand-offs"
    );
    assert_eq!(
        after.edge_wakeups - before.edge_wakeups,
        0,
        "attached commands on leader0 must incur 0 edge wake-ups"
    );
    assert_eq!(server.resident_stats()[0].foreign, 0);
    assert_eq!(client.misrouted(), 0);

    // 2. Safe-to-repeat query for partition 1 starting at a backup attaches
    //    partition 1 at leader0 and re-sends once.
    client.set_node(backup0);
    let hops_before_q = client.hops();
    let q1 = client.query("balance", key1.clone(), "").unwrap();
    assert!(
        matches!(&q1, Reply::Answer { position, body } if position.partition == 1 && number(body) == 0),
        "{q1:?}"
    );
    assert_eq!(client.hops(), hops_before_q + 1);
    assert!(client.is_attached(1));
    assert_eq!(client.attached_addr(1), Some(proxy_addrs[leader0]));
    assert_eq!(proxy_leader.attach_frames_for(1), 1);

    // 3. Non-idempotent command (no IdemKey) and Signal refused NotLeader are
    //    NOT silently repeated: refusal comes back with 0 hops, leader receives
    //    no extra request/attach, and the next call steers to leader with 0 hops.
    let mut fresh = GroupClient::new(proxy_addrs.clone());
    fresh.set_read_timeout(Some(PATIENCE)).unwrap();
    fresh.set_affine(true);
    fresh.set_node(backup0);

    let leader0_attaches_before = proxy_leader.attach_frames_for(0);
    let no_idem = fresh
        .call(Message::command(0, "deposit", key0.clone(), "99"))
        .unwrap();
    assert!(
        matches!(
            &no_idem,
            Reply::Refused(Refusal {
                code: RefusalCode::NotLeader,
                leader: Some(l),
                ..
            }) if usize::from(*l) == leader0
        ),
        "non-idempotent command must return NotLeader without repeating: {no_idem:?}"
    );
    assert_eq!(fresh.hops(), 0);
    assert_eq!(
        proxy_leader.attach_frames_for(0),
        leader0_attaches_before,
        "non-idempotent command must not attach and repeat at leader0"
    );

    // Next call uses the steered leader route, attaches partition 0 at leader0,
    // and confirms balance is still 15 (10 + 5*1; 99 was NOT applied!).
    let bal = fresh.query("balance", key0.clone(), "").unwrap();
    assert!(
        matches!(&bal, Reply::Answer { position, body } if position.partition == 0 && number(body) == 15),
        "expected balance 15 (non-idempotent 99 must not have applied), got {bal:?}"
    );
    assert_eq!(fresh.hops(), 0);
    assert!(fresh.is_attached(0));
    assert_eq!(fresh.attached_addr(0), Some(proxy_addrs[leader0]));

    // Signal starting at a backup is also never repeated silently.
    let mut fresh_sig = GroupClient::new(proxy_addrs);
    fresh_sig.set_read_timeout(Some(PATIENCE)).unwrap();
    fresh_sig.set_affine(true);
    fresh_sig.set_node(backup0);
    let attaches_before_sig = proxy_leader.attach_frames_for(0);
    let sig = fresh_sig
        .call(Message::signal(0, "note", key0, "hello"))
        .unwrap();
    assert!(
        matches!(
            &sig,
            Reply::Refused(Refusal {
                code: RefusalCode::NotLeader,
                ..
            })
        ),
        "signal must return NotLeader without repeating: {sig:?}"
    );
    assert_eq!(fresh_sig.hops(), 0);
    assert_eq!(proxy_leader.attach_frames_for(0), attaches_before_sig);

    drop(fresh_sig);
    drop(fresh);
    drop(client);
    drop(proxy_backup);
    drop(proxy_leader);
    drop(backup);
    drop(handle);
    server.shutdown();
    runtime.shutdown();
}

// ---------------------------------------------------------------------------
// Required Design §11 Test #2
// ---------------------------------------------------------------------------

#[test]
fn the_leader_of_one_partition_changing_moves_no_other_partitions_connection() {
    // Start with partition 0 led by node 0 and partition 1 led by node 1.
    let fleet = MockAffineFleet::start(&[0, 1]);
    let partitioner = fleet.partitioner();
    let key0 = key_for_partitioner(partitioner, 0);
    let key1 = key_for_partitioner(partitioner, 1);

    let mut client = GroupClient::new(fleet.addrs());
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    client.set_affine(true);

    // Warm partition 0 (at node 0) and partition 1 (at node 1) until both hold
    // live attached connections on their respective leaders.
    assert!(matches!(
        client.command("deposit", key0.clone(), "1").unwrap(),
        Reply::Accepted {
            position: Position { partition: 0, .. },
            ..
        }
    ));
    assert!(matches!(
        client.command("deposit", key0.clone(), "1").unwrap(),
        Reply::Accepted {
            position: Position { partition: 0, .. },
            ..
        }
    ));
    assert!(matches!(
        client.command("deposit", key1.clone(), "1").unwrap(),
        Reply::Accepted {
            position: Position { partition: 1, .. },
            ..
        }
    ));
    assert!(matches!(
        client.command("deposit", key1.clone(), "1").unwrap(),
        Reply::Accepted {
            position: Position { partition: 1, .. },
            ..
        }
    ));

    assert!(client.is_attached(0));
    assert!(client.is_attached(1));
    assert_eq!(client.attached_addr(0), Some(fleet.addr(0)));
    assert_eq!(client.attached_addr(1), Some(fleet.addr(1)));

    let p0_initial = fleet.last_handled_for(0);
    let p1_initial = fleet.last_handled_for(1);
    assert_eq!(p0_initial.node, 0);
    assert_eq!(p0_initial.attached_partition, Some(0));
    assert_eq!(p1_initial.node, 1);
    assert_eq!(p1_initial.attached_partition, Some(1));

    // Case A (distinct initial leaders): move ONLY partition 0 from node 0 to
    // node 2. Partition 1 at node 1 must stay on its exact same connection.
    let n1_accepts_a = fleet.accepted(1);
    let n1_attaches_a = fleet.attaches(1, 1);
    let hops_before_a = client.hops();

    fleet.set_leader(0, 2);
    let moved_a = client.command("deposit", key0.clone(), "2").unwrap();
    assert!(
        matches!(&moved_a, Reply::Accepted { position, .. } if position.partition == 0),
        "{moved_a:?}"
    );
    assert_eq!(client.hops(), hops_before_a + 1);
    assert_eq!(client.attached_addr(0), Some(fleet.addr(2)));
    assert_eq!(client.attached_addr(1), Some(fleet.addr(1)));
    until("old partition 0 attached conn closed at node 0", || {
        fleet.is_closed(p0_initial.conn_id)
    });
    assert!(
        !fleet.is_closed(p1_initial.conn_id),
        "partition 1 attached conn must NOT close when partition 0 moves"
    );

    let p0_on_n2 = fleet.last_handled_for(0);
    assert_eq!(p0_on_n2.node, 2);
    assert_eq!(p0_on_n2.attached_partition, Some(0));

    // Confirm partition 1 still uses the exact same socket ID on node 1 with 0
    // hops, 0 new accepts, and 0 new ATTACH(1) frames.
    let hops_before_p1_a = client.hops();
    let p1_reply_a = client.command("deposit", key1.clone(), "2").unwrap();
    assert!(
        matches!(&p1_reply_a, Reply::Accepted { position, .. } if position.partition == 1),
        "{p1_reply_a:?}"
    );
    assert_eq!(client.hops(), hops_before_p1_a);
    let p1_after_a = fleet.last_handled_for(1);
    assert_eq!(
        p1_after_a.conn_id, p1_initial.conn_id,
        "partition 1 must reuse its exact original attached socket"
    );
    assert_eq!(fleet.accepted(1), n1_accepts_a);
    assert_eq!(fleet.attaches(1, 1), n1_attaches_a);

    // Case B (SAME leader node for both partitions): move partition 1 to node 2
    // so BOTH partition 0 and partition 1 are attached on node 2, then move
    // ONLY partition 0 from node 2 to node 1. Partition 1's attached connection
    // on node 2 must remain open and untouched!
    fleet.set_leader(1, 2);
    let _ = client.command("deposit", key1.clone(), "3").unwrap();
    assert_eq!(client.attached_addr(0), Some(fleet.addr(2)));
    assert_eq!(client.attached_addr(1), Some(fleet.addr(2)));
    let p1_on_n2 = fleet.last_handled_for(1);
    assert_eq!(p1_on_n2.node, 2);
    assert_eq!(p1_on_n2.attached_partition, Some(1));
    assert_ne!(p0_on_n2.conn_id, p1_on_n2.conn_id);

    let n2_attaches_p1_before = fleet.attaches(2, 1);
    let hops_before_b = client.hops();
    fleet.set_leader(0, 1);
    let moved_b = client.command("deposit", key0.clone(), "4").unwrap();
    assert!(
        matches!(&moved_b, Reply::Accepted { position, .. } if position.partition == 0),
        "{moved_b:?}"
    );
    assert_eq!(client.hops(), hops_before_b + 1);
    assert_eq!(client.attached_addr(0), Some(fleet.addr(1)));
    assert_eq!(client.attached_addr(1), Some(fleet.addr(2)));
    until("old partition 0 attached conn closed at node 2", || {
        fleet.is_closed(p0_on_n2.conn_id)
    });
    assert!(
        !fleet.is_closed(p1_on_n2.conn_id),
        "partition 1 on node 2 must stay open when co-located partition 0 moves away"
    );

    let hops_before_p1_b = client.hops();
    let _ = client.command("deposit", key1.clone(), "4").unwrap();
    assert_eq!(client.hops(), hops_before_p1_b);
    let p1_after_b = fleet.last_handled_for(1);
    assert_eq!(p1_after_b.conn_id, p1_on_n2.conn_id);
    assert_eq!(fleet.attaches(2, 1), n2_attaches_p1_before);

    // Case C (non-idempotent move): move partition 0 from node 1 to node 0 and
    // send a non-idempotent command. Partition 0 detaches from node 1 without
    // repeating at node 0, while partition 1 at node 2 stays untouched.
    let n0_p0_hits_before = fleet.handled_count_at(0, 0);
    let hops_before_c = client.hops();
    fleet.set_leader(0, 0);
    let refused = client
        .call(Message::command(0, "deposit", key0.clone(), "55"))
        .unwrap();
    assert!(
        matches!(
            &refused,
            Reply::Refused(Refusal {
                code: RefusalCode::NotLeader,
                leader: Some(0),
                ..
            })
        ),
        "{refused:?}"
    );
    assert_eq!(client.hops(), hops_before_c);
    assert!(!client.is_attached(0));
    assert!(client.is_attached(1));
    assert_eq!(
        fleet.handled_count_at(0, 0),
        n0_p0_hits_before,
        "non-idempotent command must not be repeated at new leader"
    );
    assert!(!fleet.is_closed(p1_on_n2.conn_id));

    // Next safe call on partition 0 attaches directly at node 0 with 0 hops,
    // and partition 1 still reuses its untouched socket at node 2.
    let q0 = client.query("balance", key0.clone(), "").unwrap();
    assert!(matches!(&q0, Reply::Answer { position, .. } if position.partition == 0));
    assert_eq!(client.hops(), hops_before_c);
    assert_eq!(client.attached_addr(0), Some(fleet.addr(0)));
    let _ = client.query("balance", key1.clone(), "").unwrap();
    assert_eq!(fleet.last_handled_for(1).conn_id, p1_on_n2.conn_id);

    // Case D (single-seed learned addresses): seed ONLY node 0; client
    // discovers learned nodes 1 and 2 via Routes TLV, attaches p0 at node 1
    // and p1 at node 2, then moves ONLY p0 to node 2 without disturbing p1.
    fleet.set_leader(0, 1);
    fleet.set_leader(1, 2);
    let mut learned_client = GroupClient::new(vec![fleet.addr(0)]);
    learned_client.set_read_timeout(Some(PATIENCE)).unwrap();
    learned_client.set_affine(true);

    let _ = learned_client.query("balance", key0.clone(), "").unwrap();
    let _ = learned_client.query("balance", key1.clone(), "").unwrap();
    assert_eq!(learned_client.attached_addr(0), Some(fleet.addr(1)));
    assert_eq!(learned_client.attached_addr(1), Some(fleet.addr(2)));
    let learned_p1 = fleet.last_handled_for(1);
    assert_eq!(learned_p1.node, 2);
    assert_eq!(learned_p1.attached_partition, Some(1));

    let n2_attaches_before_d = fleet.attaches(2, 1);
    fleet.set_leader(0, 2);
    let _ = learned_client.query("balance", key0.clone(), "").unwrap();
    assert_eq!(learned_client.attached_addr(0), Some(fleet.addr(2)));
    assert!(!fleet.is_closed(learned_p1.conn_id));

    let _ = learned_client.query("balance", key1.clone(), "").unwrap();
    assert_eq!(fleet.last_handled_for(1).conn_id, learned_p1.conn_id);
    assert_eq!(fleet.attaches(2, 1), n2_attaches_before_d);

    drop(learned_client);
    drop(client);
}

// ---------------------------------------------------------------------------
// Fallback (no CAP_AFFINE, refused ATTACH + backoff), >64 KiB, blobs, idle
// ---------------------------------------------------------------------------

#[test]
fn a_group_without_cap_affine_or_with_refused_attach_falls_back_and_routes_oversized_and_blobs_ordinarily()
 {
    // Part A: Real 3-node group with attach_to_partitions = false (no
    // CAP_AFFINE). GroupClient with set_affine(true) works over ordinary
    // connections with 0 ATTACH frames and at most 1 connection per node.
    {
        let (nodes, real_addrs) = start_real_group(2, true, |c| {
            c.attach_to_partitions = false;
        });
        let proxies: Vec<RecordingProxy> = real_addrs
            .iter()
            .map(|&a| RecordingProxy::start(a))
            .collect();
        let proxy_addrs: Vec<SocketAddr> = proxies.iter().map(RecordingProxy::addr).collect();
        let handle = nodes[0].runtime.handle();
        let key0 = key_for_handle(&handle, 0);
        let key1 = key_for_handle(&handle, 1);
        drop(handle);
        let _ = wait_primary(&real_addrs, &key0);
        let _ = wait_primary(&real_addrs, &key1);

        let mut client = GroupClient::new(proxy_addrs);
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        client.set_affine(true);

        for _ in 0..4 {
            let r0 = client.command("deposit", key0.clone(), "2").unwrap();
            assert!(matches!(r0, Reply::Accepted { .. }), "{r0:?}");
            let r1 = client.command("deposit", key1.clone(), "3").unwrap();
            assert!(matches!(r1, Reply::Accepted { .. }), "{r1:?}");
        }
        let stored = client.store_blob(b"group-ordinary-blob").unwrap();
        let Reply::BlobStored { blob } = stored else {
            panic!("expected BlobStored, got {stored:?}");
        };
        let loaded = client.load_blob(&blob).unwrap();
        assert_eq!(
            loaded,
            Reply::Blob {
                blob,
                body: Bytes::from_static(b"group-ordinary-blob"),
            }
        );

        assert_eq!(client.attached_count(), 0);
        for (idx, proxy) in proxies.iter().enumerate() {
            assert_eq!(
                proxy.attach_count(),
                0,
                "node {idx} without CAP_AFFINE must never receive ATTACH"
            );
            assert!(
                proxy.accepted() <= 1,
                "node {idx} without CAP_AFFINE must use at most 1 ordinary connection (got {})",
                proxy.accepted()
            );
        }

        drop(client);
        drop(proxies);
        for node in nodes {
            node.stop();
        }
    }

    // Part B: Refused ATTACH (max_attached = 1) with exponential backoff +
    // recovery, plus oversized (>64 KiB) memo & blob ordinary routing.
    {
        let runtime = Runtime::builder(Ledger)
            .memory()
            .partitions(2)
            .blobs(MemBlobStore::new())
            .start()
            .unwrap();
        let handle = runtime.handle();
        let key0 = key_for_handle(&handle, 0);
        let key1 = key_for_handle(&handle, 1);

        let server = Server::builder(&runtime)
            .configure(|c| {
                c.edges = 1;
                c.attach_to_partitions = true;
                c.max_attached = 1;
            })
            .listen(Protocol::Native, local())
            .tell_routing(0)
            .start()
            .unwrap();
        let direct_addr = server.addr(Protocol::Native).unwrap();
        let proxy = RecordingProxy::start(direct_addr);

        // Hold partition 0's sole attached slot.
        let mut holder = Client::connect(direct_addr).unwrap();
        assert!(holder.attach(0).unwrap().is_ok());

        assert_eq!(DEFAULT_ATTACH_BACKOFF, Duration::from_secs(1));
        assert_eq!(MAX_ATTACH_BACKOFF, Duration::from_secs(30));

        let mut client = GroupClient::new(vec![proxy.addr()]);
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        client.set_affine(true);

        // First call learns hello + partition 0 owner; subsequent calls try
        // ATTACH(0) once, get Overloaded, succeed over ordinary, and do NOT
        // re-ask ATTACH(0) during the 1s cooldown.
        for _ in 0..6 {
            let r = client.command("deposit", key0.clone(), "1").unwrap();
            assert!(matches!(r, Reply::Accepted { .. }), "{r:?}");
        }
        assert!(!client.is_attached(0));
        assert_eq!(proxy.attach_frames_for(0), 1);

        // Partition 1 still has a free slot and attaches normally.
        let _ = client.command("deposit", key1.clone(), "1").unwrap();
        let _ = client.command("deposit", key1.clone(), "1").unwrap();
        assert!(client.is_attached(1));
        assert_eq!(proxy.attach_frames_for(1), 1);

        // Shorten backoff, release holder's slot, wait out cooldown, and verify
        // partition 0 attaches cleanly.
        client
            .set_attach_backoff(Duration::from_millis(50), Duration::from_millis(200))
            .unwrap();
        drop(holder);
        until("partition 0 place released", || {
            server.resident_stats()[0].attached == 0
        });
        thread::sleep(Duration::from_millis(220));

        let recovered = client.command("deposit", key0.clone(), "3").unwrap();
        assert!(matches!(recovered, Reply::Accepted { .. }), "{recovered:?}");
        assert!(client.is_attached(0));
        assert_eq!(proxy.attach_frames_for(0), 2);

        // Oversized (>64 KiB) memo and blobs route strictly over ordinary
        // connection without disturbing partition 0's attached connection.
        let large_payload = vec![b'g'; 70 * 1024];
        let memo_reply = client.command("memo", key0.clone(), large_payload).unwrap();
        assert!(
            matches!(memo_reply, Reply::Accepted { .. }),
            "{memo_reply:?}"
        );

        let stored = client.store_blob(b"group-affine-blob").unwrap();
        let Reply::BlobStored { blob } = stored else {
            panic!("expected BlobStored, got {stored:?}");
        };
        let loaded = client.load_blob(&blob).unwrap();
        assert_eq!(
            loaded,
            Reply::Blob {
                blob,
                body: Bytes::from_static(b"group-affine-blob"),
            }
        );

        let conns = proxy.snapshot();
        let ordinary = &conns[0];
        assert!(
            ordinary.iter().any(
                |f| matches!(f, SeenFrame::Message { payload_len, .. } if *payload_len == 70 * 1024)
            ),
            "70 KiB memo must travel on ordinary connection: {ordinary:?}"
        );
        assert!(
            ordinary.iter().any(
                |f| matches!(f, SeenFrame::StoreBlob { len } if *len == b"group-affine-blob".len())
            ),
            "STORE_BLOB must travel on ordinary connection"
        );
        assert!(
            ordinary.contains(&SeenFrame::LoadBlob),
            "LOAD_BLOB must travel on ordinary connection"
        );
        for att_conn in conns
            .iter()
            .filter(|frames| frames.contains(&SeenFrame::Attach(0)))
        {
            assert!(
                !att_conn.iter().any(|f| match f {
                    SeenFrame::StoreBlob { .. } | SeenFrame::LoadBlob => true,
                    SeenFrame::Message { payload_len, .. } => {
                        *payload_len > frame::ATTACHED_MAX_FRAME
                    }
                    SeenFrame::MessageBatch { max_payload_len } => {
                        *max_payload_len > frame::ATTACHED_MAX_FRAME
                    }
                    _ => false,
                }),
                "attached connection must never carry blobs or >64 KiB frames: {att_conn:?}"
            );
        }

        // Partition 0's attached connection remains healthy with 0 hand-offs.
        let before = handle.path_counts(0);
        for _ in 0..5 {
            let r = client.command("deposit", key0.clone(), "1").unwrap();
            assert!(matches!(r, Reply::Accepted { .. }), "{r:?}");
        }
        let after = handle.path_counts(0);
        assert_eq!(after.total_handoffs() - before.total_handoffs(), 0);
        assert_eq!(after.total_wakeups() - before.total_wakeups(), 0);

        drop(client);
        drop(proxy);
        server.shutdown();
        runtime.shutdown();
    }

    // Part C: Idle-closed attached connection is transparently recreated and
    // re-attached on next use without error or duplicate apply.
    {
        let runtime = Runtime::builder(Ledger)
            .memory()
            .partitions(2)
            .start()
            .unwrap();
        let handle = runtime.handle();
        let key0 = key_for_handle(&handle, 0);

        let server = Server::builder(&runtime)
            .configure(|c| {
                c.edges = 1;
                c.attach_to_partitions = true;
                c.wire.idle_timeout = 120_000_000;
            })
            .listen(Protocol::Native, local())
            .tell_routing(0)
            .start()
            .unwrap();
        let proxy = RecordingProxy::start(server.addr(Protocol::Native).unwrap());

        let mut client = GroupClient::new(vec![proxy.addr()]);
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        client.set_affine(true);

        // Warm and attach partition 0.
        let _ = client.command("deposit", key0.clone(), "5").unwrap();
        let _ = client.command("deposit", key0.clone(), "5").unwrap();
        assert!(client.is_attached(0));
        assert_eq!(proxy.attach_frames_for(0), 1);

        until("attached connection closed for idleness", || {
            server.resident_stats()[0].attached == 0 && proxy.attached_conn_eof(0, 0)
        });

        // Next non-idempotent command transparently recreates and re-attaches
        // without error or duplicate apply.
        let after_idle = client
            .call(Message::command(0, "deposit", key0.clone(), "7"))
            .unwrap();
        assert!(
            matches!(&after_idle, Reply::Accepted { position, body } if position.partition == 0 && number(body) == 17),
            "{after_idle:?}"
        );
        assert!(client.is_attached(0));
        assert_eq!(proxy.attach_frames_for(0), 2);

        drop(client);
        drop(proxy);
        server.shutdown();
        runtime.shutdown();
    }
}

// ---------------------------------------------------------------------------
// TLS GroupClient partition attachment, learned moves, barring, and identity
// ---------------------------------------------------------------------------

#[cfg(feature = "tls")]
mod tls_tests {
    use super::*;
    use zero_rs_client::rustls;
    use zero_rs_client::rustls::RootCertStore;
    use zero_rs_client::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use zr_server::TlsSettings;

    struct Authority {
        key: rcgen::KeyPair,
        cert: rcgen::Certificate,
    }

    impl Authority {
        fn new() -> Authority {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::DigitalSignature,
            ];
            let cert = params.self_signed(&key).unwrap();
            Authority { key, cert }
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

        fn server_tls_settings(&self, dns: &str) -> TlsSettings {
            let srv_key = rcgen::KeyPair::generate().unwrap();
            let mut srv_params = rcgen::CertificateParams::new(vec![dns.to_owned()]).unwrap();
            srv_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            let srv_cert = srv_params
                .signed_by(&srv_key, &self.cert, &self.key)
                .unwrap();
            TlsSettings::new(
                vec![CertificateDer::from(srv_cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
            )
        }
    }

    fn tls_read_more(
        conn: &mut rustls::ServerConnection,
        stream: &mut TcpStream,
        buf: &mut [u8],
        len: &mut usize,
        stop: &AtomicBool,
    ) -> bool {
        loop {
            if stop.load(Ordering::Acquire) {
                return false;
            }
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
                Ok(0) => return false,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        return false;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return false,
            }
        }
    }

    fn tls_send_all(
        conn: &mut rustls::ServerConnection,
        stream: &mut TcpStream,
        bytes: &[u8],
    ) -> bool {
        if conn.writer().write_all(bytes).is_err() {
            return false;
        }
        while conn.wants_write() {
            match conn.write_tls(stream) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return false,
            }
        }
        true
    }

    /// Concurrent multi-connection TLS native node supporting `CAP_AFFINE` and
    /// tracking TCP accepts, `ATTACH` frames, per-connection socket IDs, and
    /// closed sockets.
    struct TlsAffineNode {
        addr: SocketAddr,
        stop: Arc<AtomicBool>,
        accepts: Arc<AtomicUsize>,
        attaches: Arc<Mutex<BTreeMap<PartitionId, usize>>>,
        closed_conns: Arc<Mutex<BTreeSet<usize>>>,
        thread: Option<JoinHandle<()>>,
    }

    impl TlsAffineNode {
        fn start(
            tls_config: Arc<rustls::ServerConfig>,
            hello: ServerHello,
            handler: impl Fn(usize, Option<PartitionId>, &Message) -> Reply + Send + Sync + 'static,
        ) -> TlsAffineNode {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let accepts = Arc::new(AtomicUsize::new(0));
            let attaches = Arc::new(Mutex::new(BTreeMap::new()));
            let closed_conns = Arc::new(Mutex::new(BTreeSet::new()));
            let next_conn_id = Arc::new(AtomicUsize::new(1));
            let handler = Arc::new(handler);

            let stop_ref = Arc::clone(&stop);
            let acc_ref = Arc::clone(&accepts);
            let att_ref = Arc::clone(&attaches);
            let closed_ref = Arc::clone(&closed_conns);

            let thread = thread::spawn(move || {
                let mut workers = Vec::new();
                while !stop_ref.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            acc_ref.fetch_add(1, Ordering::AcqRel);
                            let conn_id = next_conn_id.fetch_add(1, Ordering::AcqRel);
                            let tls_cfg = Arc::clone(&tls_config);
                            let stop_w = Arc::clone(&stop_ref);
                            let att_w = Arc::clone(&att_ref);
                            let closed_w = Arc::clone(&closed_ref);
                            let handler_w = Arc::clone(&handler);
                            workers.push(thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(TICK));
                                let _ = stream.set_write_timeout(Some(PATIENCE));
                                let _ = stream.set_nodelay(true);
                                let Ok(mut conn) = rustls::ServerConnection::new(tls_cfg) else {
                                    lock(&closed_w).insert(conn_id);
                                    return;
                                };
                                while conn.is_handshaking() {
                                    if stop_w.load(Ordering::Acquire) {
                                        lock(&closed_w).insert(conn_id);
                                        return;
                                    }
                                    match conn.complete_io(&mut stream) {
                                        Ok(_) => {}
                                        Err(e)
                                            if matches!(
                                                e.kind(),
                                                io::ErrorKind::WouldBlock
                                                    | io::ErrorKind::TimedOut
                                                    | io::ErrorKind::Interrupted
                                            ) => {}
                                        Err(_) => {
                                            lock(&closed_w).insert(conn_id);
                                            return;
                                        }
                                    }
                                }

                                let mut decoder =
                                    FrameDecoder::new(Direction::ToServer, FrameLimits::default());
                                let mut buf = vec![0u8; 64 * 1024];
                                let mut len = 0usize;
                                while len < PREFACE.len() {
                                    if !tls_read_more(
                                        &mut conn,
                                        &mut stream,
                                        &mut buf,
                                        &mut len,
                                        &stop_w,
                                    ) {
                                        lock(&closed_w).insert(conn_id);
                                        return;
                                    }
                                }
                                if buf[..PREFACE.len()] != PREFACE {
                                    lock(&closed_w).insert(conn_id);
                                    return;
                                }
                                let mut at = PREFACE.len();
                                let mut got_hello = false;
                                while !got_hello {
                                    let mut slice = &buf[at..len];
                                    if let Ok(Some(frame)) = decoder.decode(&mut slice) {
                                        at = len - slice.len();
                                        if let Ok(ClientFrame::Ping(_)) = ClientFrame::parse(frame)
                                        {
                                            let mut out = Vec::new();
                                            frame::put_server_hello(&mut out, &hello).unwrap();
                                            if !tls_send_all(&mut conn, &mut stream, &out) {
                                                lock(&closed_w).insert(conn_id);
                                                return;
                                            }
                                            got_hello = true;
                                        }
                                    } else {
                                        at = 0;
                                        len = 0;
                                        if !tls_read_more(
                                            &mut conn,
                                            &mut stream,
                                            &mut buf,
                                            &mut len,
                                            &stop_w,
                                        ) {
                                            lock(&closed_w).insert(conn_id);
                                            return;
                                        }
                                    }
                                }

                                let mut attached_partition = None;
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
                                                ClientFrame::Attach { partition } => {
                                                    attached_partition = Some(partition);
                                                    *lock(&att_w).entry(partition).or_insert(0) +=
                                                        1;
                                                    let limits =
                                                        FrameLimits::default().attached(1024);
                                                    let ans = Attached::ok(partition, limits);
                                                    frame::put_attached(&mut out, &ans).unwrap();
                                                }
                                                ClientFrame::Message(msg) => {
                                                    let req = msg.request;
                                                    let reply = handler_w(
                                                        conn_id,
                                                        attached_partition,
                                                        &msg,
                                                    );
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
                                            if !tls_send_all(&mut conn, &mut stream, &out) {
                                                break;
                                            }
                                        }
                                        Ok(None) => {
                                            at = 0;
                                            len = 0;
                                            if !tls_read_more(
                                                &mut conn,
                                                &mut stream,
                                                &mut buf,
                                                &mut len,
                                                &stop_w,
                                            ) {
                                                break;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                                lock(&closed_w).insert(conn_id);
                            }));
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
                for w in workers {
                    let _ = w.join();
                }
            });

            TlsAffineNode {
                addr,
                stop,
                accepts,
                attaches,
                closed_conns,
                thread: Some(thread),
            }
        }

        fn accepts(&self) -> usize {
            self.accepts.load(Ordering::Acquire)
        }

        fn attaches(&self, partition: PartitionId) -> usize {
            lock(&self.attaches).get(&partition).copied().unwrap_or(0)
        }

        fn is_closed(&self, conn_id: usize) -> bool {
            lock(&self.closed_conns).contains(&conn_id)
        }
    }

    impl Drop for TlsAffineNode {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    #[test]
    fn tls_group_client_attaches_by_partition_and_moves_leader_over_tls() {
        // Part 1: Real HTTPS (ALPN zr1) `zr_server` + `zr_runtime` leader with
        // `attach_to_partitions = true` and `tell_routing(0)`, paired with a
        // TLS backup node that redirects `NotLeader` to the real HTTPS server.
        {
            let ca = Authority::new();
            let runtime = Runtime::builder(Ledger)
                .partitions(2)
                .memory()
                .blobs(MemBlobStore::new())
                .start()
                .unwrap();
            let handle = runtime.handle();
            let key0 = key_for_handle(&handle, 0);
            let key1 = key_for_handle(&handle, 1);
            let hello = ServerHello {
                capabilities: frame::CAPABILITIES | frame::CAP_AFFINE,
                partitions: Some(u64::from(handle.partitions())),
                routing: Some(handle.routing_hash()),
                ..ServerHello::new()
            };
            let server = Server::builder(&runtime)
                .configure(|c| {
                    c.edges = 1;
                    c.attach_to_partitions = true;
                })
                .listen(Protocol::Https, local())
                .tls(ca.server_tls_settings("n1.group.test"))
                .tell_routing(0)
                .start()
                .unwrap();
            let leader_https = server.addr(Protocol::Https).unwrap();

            let h_redir = handle.clone();
            let backup_n0 = TlsAffineNode::start(
                ca.server_config(&["n0.group.test"]),
                hello,
                move |_conn_id, _att, msg| {
                    let p = h_redir.partition_of(&msg.key);
                    let route = RefusalRoute::default()
                        .with_epoch(1)
                        .with_view(1)
                        .with_members(vec![(1, leader_https.to_string())])
                        .with_own(true)
                        .with_address(leader_https.to_string());
                    Reply::Refused(
                        Refusal::not_leader(Some(1), "not primary")
                            .with_partition(p)
                            .with_route(route),
                    )
                },
            );

            let mut client = GroupClient::with_tls(
                &[
                    (backup_n0.addr, "n0.group.test"),
                    (leader_https, "n1.group.test"),
                ],
                ca.roots(),
                zero_rs_client::ClientConfig::default(),
            )
            .unwrap();
            client.set_read_timeout(Some(PATIENCE)).unwrap();
            client.set_affine(true);
            client.set_node(0);

            let r0 = client.command("deposit", key0.clone(), "8").unwrap();
            assert!(
                matches!(&r0, Reply::Accepted { position, body } if position.partition == 0 && number(body) == 8),
                "{r0:?}"
            );
            assert_eq!(client.hops(), 1);
            assert!(client.is_attached(0));
            assert_eq!(client.attached_addr(0), Some(leader_https));
            assert_eq!(backup_n0.attaches(0), 0);

            let before = handle.path_counts(0);
            for _ in 0..4 {
                let r = client.command("deposit", key0.clone(), "1").unwrap();
                assert!(matches!(r, Reply::Accepted { .. }), "{r:?}");
            }
            let after = handle.path_counts(0);
            assert_eq!(after.total_handoffs() - before.total_handoffs(), 0);
            assert_eq!(after.edge_wakeups - before.edge_wakeups, 0);

            let _ = client.command("deposit", key1.clone(), "4").unwrap();
            let _ = client.command("deposit", key1.clone(), "4").unwrap();
            assert!(client.is_attached(1));
            assert_eq!(client.attached_addr(1), Some(leader_https));

            let stored = client.store_blob(b"tls-group-blob").unwrap();
            let Reply::BlobStored { blob } = stored else {
                panic!("expected BlobStored, got {stored:?}");
            };
            let loaded = client.load_blob(&blob).unwrap();
            assert_eq!(
                loaded,
                Reply::Blob {
                    blob,
                    body: Bytes::from_static(b"tls-group-blob"),
                }
            );

            drop(client);
            drop(backup_n0);
            drop(handle);
            server.shutdown();
            runtime.shutdown();
        }

        // Part 2: Single-seed learned TLS fleet (`n<node>.fleet.test`):
        // attach p0 at learned n1 and p1 at learned n2, then move ONLY p0's
        // leader from n1 -> n2 while p1's attached TLS socket at n2 stays open.
        {
            let ca = Authority::new();
            let partitioner = Partitioner::with_routing_hash(2, RoutingHash::Hash64);
            let key0 = key_for_partitioner(partitioner, 0);
            let key1 = key_for_partitioner(partitioner, 1);
            let hello = ServerHello {
                capabilities: frame::CAPABILITIES | frame::CAP_AFFINE,
                partitions: Some(2),
                routing: Some(RoutingHash::Hash64),
                cluster_id: Some(7),
                ..ServerHello::new()
            };

            let truth = Arc::new(RwLock::new([
                PartTruth {
                    epoch: 1,
                    view: 1,
                    leader: 1,
                    members: vec![0, 1, 2],
                },
                PartTruth {
                    epoch: 1,
                    view: 1,
                    leader: 2,
                    members: vec![0, 1, 2],
                },
            ]));
            let addrs_book = Arc::new(RwLock::new(BTreeMap::<NodeId, SocketAddr>::new()));
            let last_seen = Arc::new(Mutex::new(BTreeMap::<
                PartitionId,
                (NodeId, usize, Option<PartitionId>),
            >::new()));

            let make_handler = |node: NodeId| {
                let truth = Arc::clone(&truth);
                let addrs_book = Arc::clone(&addrs_book);
                let last_seen = Arc::clone(&last_seen);
                move |conn_id: usize, attached_p: Option<PartitionId>, msg: &Message| -> Reply {
                    let p = partitioner.partition_of(&msg.key);
                    lock(&last_seen).insert(p, (node, conn_id, attached_p));
                    let st = truth.read().unwrap()[p as usize].clone();
                    if st.leader == node {
                        let pos = Position {
                            partition: p,
                            lsn: Lsn(st.epoch * 100 + st.view),
                        };
                        return match msg.kind {
                            Kind::Query => Reply::Answer {
                                position: pos,
                                body: Bytes::from(format!("n{node}-p{p}")),
                            },
                            Kind::Command => Reply::Accepted {
                                position: pos,
                                body: Bytes::from(format!("n{node}-p{p}")),
                            },
                            _ => Reply::Signalled,
                        };
                    }
                    let book = addrs_book.read().unwrap();
                    let members: Vec<(u16, String)> = st
                        .members
                        .iter()
                        .map(|&n| (n, book[&n].to_string()))
                        .collect();
                    let route = RefusalRoute::default()
                        .with_epoch(st.epoch)
                        .with_view(st.view)
                        .with_members(members)
                        .with_own(true)
                        .with_address(book[&st.leader].to_string());
                    Reply::Refused(
                        Refusal::not_leader(Some(st.leader), "not primary")
                            .with_partition(p)
                            .with_route(route),
                    )
                }
            };

            let n0 =
                TlsAffineNode::start(ca.server_config(&["n0.fleet.test"]), hello, make_handler(0));
            let n1 =
                TlsAffineNode::start(ca.server_config(&["n1.fleet.test"]), hello, make_handler(1));
            let n2 =
                TlsAffineNode::start(ca.server_config(&["n2.fleet.test"]), hello, make_handler(2));
            {
                let mut book = addrs_book.write().unwrap();
                book.insert(0, n0.addr);
                book.insert(1, n1.addr);
                book.insert(2, n2.addr);
            }

            // Seed ONLY n0; n1 and n2 are learned TLS fleet addresses.
            let mut client = GroupClient::with_tls(
                &[(n0.addr, "n0.fleet.test")],
                ca.roots(),
                zero_rs_client::ClientConfig::default(),
            )
            .unwrap();
            client.set_read_timeout(Some(PATIENCE)).unwrap();
            client.set_affine(true);

            let q0 = client.query("balance", key0.clone(), "").unwrap();
            assert!(matches!(&q0, Reply::Answer { position, .. } if position.partition == 0));
            assert_eq!(client.attached_addr(0), Some(n1.addr));
            let (p0_node, p0_conn_n1, p0_att) = lock(&last_seen)[&0];
            assert_eq!(p0_node, 1);
            assert_eq!(p0_att, Some(0));

            let q1 = client.query("balance", key1.clone(), "").unwrap();
            assert!(matches!(&q1, Reply::Answer { position, .. } if position.partition == 1));
            assert_eq!(client.attached_addr(1), Some(n2.addr));
            let (p1_node, p1_conn_n2, p1_att) = lock(&last_seen)[&1];
            assert_eq!(p1_node, 2);
            assert_eq!(p1_att, Some(1));

            // Move ONLY p0 from n1 -> n2 while p1 stays at n2.
            let n2_attaches_p1_before = n2.attaches(1);
            let hops_before = client.hops();
            {
                let mut st = truth.write().unwrap();
                st[0].leader = 2;
                st[0].view += 1;
            }
            let moved = client.command("deposit", key0.clone(), "5").unwrap();
            assert!(matches!(&moved, Reply::Accepted { position, .. } if position.partition == 0));
            assert_eq!(client.hops(), hops_before + 1);
            assert_eq!(client.attached_addr(0), Some(n2.addr));
            assert_eq!(client.attached_addr(1), Some(n2.addr));
            until("old TLS attached socket for p0 closed on n1", || {
                n1.is_closed(p0_conn_n1)
            });
            assert!(
                !n2.is_closed(p1_conn_n2),
                "p1's TLS attached socket on n2 must stay open when p0 moves"
            );

            let hops_after_move = client.hops();
            let q1_after = client.query("balance", key1.clone(), "").unwrap();
            assert!(matches!(&q1_after, Reply::Answer { position, .. } if position.partition == 1));
            assert_eq!(client.hops(), hops_after_move);
            assert_eq!(lock(&last_seen)[&1].1, p1_conn_n2);
            assert_eq!(n2.attaches(1), n2_attaches_p1_before);

            drop(client);
        }
    }

    #[test]
    fn tls_affine_learned_redirects_fail_closed_bar_bad_nodes_and_reverify_node_identity() {
        let good_ca = Authority::new();
        let rogue_ca = Authority::new();
        let partitioner = Partitioner::with_routing_hash(2, RoutingHash::Hash64);
        let key0 = key_for_partitioner(partitioner, 0);
        let hello = ServerHello {
            capabilities: frame::CAPABILITIES | frame::CAP_AFFINE,
            partitions: Some(2),
            routing: Some(RoutingHash::Hash64),
            cluster_id: Some(7),
            ..ServerHello::new()
        };

        let answer_p0 =
            |_conn_id: usize, _att: Option<PartitionId>, _msg: &Message| Reply::Answer {
                position: Position {
                    partition: 0,
                    lsn: Lsn(7),
                },
                body: Bytes::from_static(b"ok"),
            };

        let untrusted_n1 =
            TlsAffineNode::start(rogue_ca.server_config(&["n1.fleet.test"]), hello, answer_p0);
        let wrong_name_n1 =
            TlsAffineNode::start(good_ca.server_config(&["n9.fleet.test"]), hello, answer_p0);
        let good_n1 =
            TlsAffineNode::start(good_ca.server_config(&["n1.fleet.test"]), hello, answer_p0);

        // Plain-TCP listener that must fail closed under TLS (never downgrade).
        let plain_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        plain_listener.set_nonblocking(true).unwrap();
        let plain_addr = plain_listener.local_addr().unwrap();
        let plain_accepts = Arc::new(AtomicUsize::new(0));
        let saw_plaintext_preface = Arc::new(AtomicBool::new(false));
        let plain_stop = Arc::new(AtomicBool::new(false));
        let plain_thread = {
            let accepts = Arc::clone(&plain_accepts);
            let saw_plain = Arc::clone(&saw_plaintext_preface);
            let stop = Arc::clone(&plain_stop);
            thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    match plain_listener.accept() {
                        Ok((mut stream, _)) => {
                            accepts.fetch_add(1, Ordering::AcqRel);
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut first = [0u8; 4];
                            if stream.read_exact(&mut first).is_ok() && first == PREFACE {
                                saw_plain.store(true, Ordering::Release);
                            }
                            // Respond with non-TLS bytes and wait for the client to drop so
                            // rustls deterministically reports InvalidData rather than RST/EOF.
                            let _ = stream.write_all(b"NOT-TLS-PLAIN\r\n");
                            let _ = stream.flush();
                            let mut drain = [0u8; 64];
                            let _ = stream.read(&mut drain);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
            })
        };

        // Trusted TLS seed n0 redirecting partition 0 to a controllable target.
        let redirect = Arc::new(Mutex::new((1u16, untrusted_n1.addr, 2u64)));
        let seed = {
            let redirect = Arc::clone(&redirect);
            TlsAffineNode::start(
                good_ca.server_config(&["n0.fleet.test"]),
                hello,
                move |_conn_id, _att, _msg| {
                    let (leader, addr, epoch) = *lock(&redirect);
                    let route = RefusalRoute::default()
                        .with_epoch(epoch)
                        .with_view(1)
                        .with_members(vec![(leader, addr.to_string())])
                        .with_own(false)
                        .with_address(addr.to_string());
                    Reply::Refused(
                        Refusal::not_leader(Some(leader), "redirect")
                            .with_partition(0)
                            .with_route(route),
                    )
                },
            )
        };

        let mut client = GroupClient::with_tls(
            &[(seed.addr, "n0.fleet.test")],
            good_ca.roots(),
            zero_rs_client::ClientConfig::default(),
        )
        .unwrap();
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        client.set_affine(true);

        // (b1) Untrusted CA, (b2) wrong DNS SAN, (b3) plain-TCP listener: each
        // fails closed on attach attempt, permanently bars the address, and
        // subsequent re-queries incur 0 extra hops and 0 extra TCP accepts.
        let bad_cases: [(SocketAddr, u64, &Arc<AtomicUsize>); 3] = [
            (untrusted_n1.addr, 2, &untrusted_n1.accepts),
            (wrong_name_n1.addr, 3, &wrong_name_n1.accepts),
            (plain_addr, 4, &plain_accepts),
        ];
        for (bad_addr, epoch, accepts) in bad_cases {
            *lock(&redirect) = (1, bad_addr, epoch);
            client.set_node(0);
            let err = client.query("balance", key0.clone(), "").unwrap_err();
            assert!(
                matches!(
                    err.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::PermissionDenied
                ),
                "expected TLS fail-closed error for {bad_addr}, got {err:?}"
            );
            assert_eq!(client.attached_count(), 0);

            let accepts_after = accepts.load(Ordering::Acquire);
            assert_eq!(accepts_after, 1);
            let hops_before = client.hops();
            client.set_node(0);
            let recheck = client.query("balance", key0.clone(), "").unwrap();
            assert!(
                matches!(
                    recheck,
                    Reply::Refused(Refusal {
                        code: RefusalCode::NotLeader,
                        ..
                    })
                ),
                "barred address {bad_addr} must return NotLeader without dialing: {recheck:?}"
            );
            assert_eq!(client.hops(), hops_before);
            assert_eq!(
                accepts.load(Ordering::Acquire),
                accepts_after,
                "barred address {bad_addr} must see 0 extra TCP accepts"
            );
        }
        assert!(
            !saw_plaintext_preface.load(Ordering::Acquire),
            "TLS affine client must never downgrade a learned redirect to plain TCP"
        );

        // (b4) Valid fleet-suffix redirect to good_n1 succeeds and attaches
        // partition 0 over TLS.
        *lock(&redirect) = (1, good_n1.addr, 5);
        client.set_node(0);
        let hops_before_good = client.hops();
        let ok = client.query("balance", key0.clone(), "").unwrap();
        assert!(matches!(&ok, Reply::Answer { position, .. } if position.partition == 0));
        assert_eq!(client.hops(), hops_before_good + 1);
        assert!(client.is_attached(0));
        assert_eq!(client.attached_addr(0), Some(good_n1.addr));
        assert_eq!(good_n1.attaches(0), 1);

        // (c) Claim the exact same SocketAddr under a DIFFERENT NodeId (2 ->
        // expects n2.fleet.test while good_n1 presents n1.fleet.test): the
        // existing attached connection must be dropped and re-verification must
        // fail closed rather than reusing the n1.fleet.test-verified socket!
        client.record_members(0, 100, Some(2), &[(2, &good_n1.addr.to_string())]);
        assert!(
            !client.is_attached(0),
            "changing NodeId for the same TLS SocketAddr must drop the attached connection"
        );
        let mismatch_err = client.query("balance", key0.clone(), "").unwrap_err();
        assert!(
            matches!(
                mismatch_err.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::PermissionDenied
            ),
            "mismatched NodeId on reused SocketAddr must fail closed: {mismatch_err:?}"
        );
        assert!(!client.is_attached(0));
        assert_eq!(
            good_n1.attaches(0),
            1,
            "ATTACH must never be sent after TLS NodeId mismatch"
        );

        let accepts_after_bar = good_n1.accepts();
        let hops_after_bar = client.hops();
        *lock(&redirect) = (2, good_n1.addr, 101);
        client.set_node(0);
        let barred_recheck = client.query("balance", key0, "").unwrap();
        assert!(matches!(
            barred_recheck,
            Reply::Refused(Refusal {
                code: RefusalCode::NotLeader,
                ..
            })
        ));
        assert_eq!(client.hops(), hops_after_bar);
        assert_eq!(good_n1.accepts(), accepts_after_bar);

        drop(client);
        plain_stop.store(true, Ordering::Release);
        plain_thread.join().unwrap();
    }
}
