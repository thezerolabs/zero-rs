//! End-to-end promise, read point, position incarnation, `wait_durable`, and
//! `boundaries` path through the server carrier, gateway, backend, and runtime.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use zero_rs_server::{Protocol, Server};
use zr_auth::token::TokenId;
use zr_auth::{Acl, Claims, Keys, Kinds, Names, TokenAuth, Who, issue};
use zr_client::{Client, ClientError, ClientEvent as NativeClientEvent, Incarnation};
use zr_core::{Lsn, Position, Promise, RefusalCode, RoutingSeed, Timestamp};
use zr_gateway::{Checks, Kind, Message, Outbound, Reply, RequestId, Slot};
use zr_io::{Dir, DirLock, Faults, File, IoBuf, Pending, SimClock, SimDisk};
use zr_runtime::{
    DirStorage, GroupConfig, Inbound, MemoryAcks, MemoryQuorum, OnLoss, Origin, Outcome, PeerLinks,
    ReplicaConfig, Runtime, RuntimeConfig,
};
use zr_testkit::Ledger;
use zr_testkit::ledger::{Balance, Command};
use zr_wire::frame::CAP_PROMISE;
use zr_wire::{ClientCodec, ClientConfig, ClientEvent};

struct RawConn {
    stream: TcpStream,
    codec: ClientCodec,
    buf: Vec<u8>,
    pos: usize,
}

impl RawConn {
    fn connect(addr: SocketAddr, ask: u32) -> RawConn {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.set_nodelay(true).unwrap();
        let mut codec = ClientCodec::asking(ClientConfig::default(), ask);
        codec.hello().unwrap();
        let mut conn = RawConn {
            stream,
            codec,
            buf: Vec::new(),
            pos: 0,
        };
        conn.flush();
        while conn.codec.awaiting_hello() {
            let _ = conn.next_event();
        }
        conn
    }

    fn connect_v1(addr: SocketAddr) -> RawConn {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.set_nodelay(true).unwrap();
        RawConn {
            stream,
            codec: ClientCodec::new(ClientConfig::default()),
            buf: Vec::new(),
            pos: 0,
        }
    }

    fn flush(&mut self) {
        while !self.codec.output().is_empty() {
            let n = self.stream.write(self.codec.output()).unwrap();
            assert!(n > 0, "short write on loopback");
            self.codec.advance(n);
        }
    }

    fn next_event(&mut self) -> Option<ClientEvent> {
        loop {
            if self.pos < self.buf.len() {
                let was_awaiting = self.codec.awaiting_hello();
                let mut slice = &self.buf[self.pos..];
                let event = self.codec.receive(&mut slice).unwrap();
                self.pos = self.buf.len() - slice.len();
                if self.pos == self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                }
                if event.is_some() || (was_awaiting && !self.codec.awaiting_hello()) {
                    return event;
                }
            }
            let mut chunk = [0u8; 4096];
            let n = self.stream.read(&mut chunk).unwrap();
            assert!(n > 0, "server closed connection unexpectedly");
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn send(&mut self, message: Message) -> RequestId {
        let id = self.codec.request(message).unwrap();
        self.flush();
        id
    }

    fn recv(&mut self, id: RequestId) -> Outbound {
        loop {
            if let Some(ClientEvent::Outbound(out)) = self.next_event()
                && out.request == id
            {
                return out;
            }
        }
    }

    fn call(&mut self, message: Message) -> Outbound {
        let id = self.send(message);
        self.recv(id)
    }

    fn expect_no_reply(&mut self, wait: Duration) {
        assert_eq!(self.pos, self.buf.len(), "unexpected buffered bytes");
        self.stream.set_read_timeout(Some(wait)).unwrap();
        let mut byte = [0u8; 1];
        match self.stream.read(&mut byte) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Ok(n) => panic!("expected no reply while disk sync is paused, read {n} byte(s)"),
            Err(e) => panic!("unexpected read error while waiting: {e}"),
        }
        self.stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
    }
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

#[test]
fn the_promise_and_read_point_reach_the_engine_and_the_promise_reached_comes_back_in_the_reply() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();

    // Default server configuration advertises CAP_PROMISE.
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();
    let mut conn = RawConn::connect(addr, CAP_PROMISE);
    assert_ne!(conn.codec.capabilities() & CAP_PROMISE, 0);

    // Command asking for Replicated (mode is off, so answered Durable and wrapped).
    let mut cmd_rep = Message::command(0, "deposit", "alice", "5");
    cmd_rep.promise = Some(Promise::Replicated);
    let out1 = conn.call(cmd_rep);
    let pos1 = match &out1.reply {
        Reply::Accepted { position, body } => {
            assert_eq!(body.as_ref(), b"5");
            *position
        }
        other => panic!("expected Accepted, got {other:?}"),
    };
    let promised1 = out1.promised.expect("positioned reply must be wrapped");
    assert_eq!(promised1.incarnation, 0);
    assert!(promised1.durable_through >= pos1.lsn);
    assert_eq!(out1.promise(), Some(Promise::Durable));

    // Command with the promise bit clear (decoded as None, resolved to Durable).
    let mut cmd_default = Message::command(0, "deposit", "alice", "7");
    cmd_default.promise = None;
    let out2 = conn.call(cmd_default);
    let pos2 = match &out2.reply {
        Reply::Accepted { position, body } => {
            assert_eq!(body.as_ref(), b"12");
            *position
        }
        other => panic!("expected Accepted, got {other:?}"),
    };
    let promised2 = out2.promised.expect("positioned reply must be wrapped");
    assert_eq!(promised2.incarnation, 0);
    assert!(promised2.durable_through >= pos2.lsn);
    assert_eq!(out2.promise(), Some(Promise::Durable));

    // Query at the memory point with after in incarnation 0 is served and wrapped.
    let mut q_ok = Message::query(0, "balance", "alice", "").with_after(pos2);
    q_ok.after_incarnation = Some(0);
    q_ok.promise = Some(Promise::Replicated);
    let q_out = conn.call(q_ok);
    let q_pos = match &q_out.reply {
        Reply::Answer { position, body } => {
            assert_eq!(body.as_ref(), b"12");
            *position
        }
        other => panic!("expected Answer, got {other:?}"),
    };
    let q_promised = q_out.promised.expect("query answer must be wrapped");
    assert_eq!(q_promised.incarnation, 0);
    assert!(q_promised.durable_through >= q_pos.lsn);
    assert_eq!(q_out.promise(), Some(Promise::Durable));

    // Query with after in future incarnation 1 is refused NotCaughtUp { incarnation: 0 }.
    let mut q_future = Message::query(0, "balance", "alice", "").with_after(pos1);
    q_future.after_incarnation = Some(1);
    let q_refused = conn.call(q_future);
    match q_refused.reply {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::NotCaughtUp);
            assert_eq!(refusal.incarnation, Some(0));
            assert!(refusal.retry_after_ms > 0);
        }
        other => panic!("expected NotCaughtUp, got {other:?}"),
    }

    // Subscribe at the memory point with after in incarnation 0 is answered and wrapped.
    let mut sub_ok = Message::subscribe(0, "alice").with_after(pos2);
    sub_ok.after_incarnation = Some(0);
    sub_ok.promise = Some(Promise::Replicated);
    let sub_out = conn.call(sub_ok);
    let sub_pos = match &sub_out.reply {
        Reply::Subscribed { mark } => mark.position(),
        other => panic!("expected Subscribed, got {other:?}"),
    };
    let sub_promised = sub_out.promised.expect("Subscribed must be wrapped");
    assert_eq!(sub_promised.incarnation, 0);
    assert!(sub_promised.durable_through >= sub_pos.lsn);
    assert_eq!(sub_out.promise(), Some(Promise::Durable));

    // Subscribe with after in incarnation 1 is refused NotCaughtUp.
    let mut sub_future = Message::subscribe(0, "bob").with_after(pos1);
    sub_future.after_incarnation = Some(1);
    let sub_refused = conn.call(sub_future);
    match sub_refused.reply {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::NotCaughtUp);
            assert_eq!(refusal.incarnation, Some(0));
        }
        other => panic!("expected NotCaughtUp, got {other:?}"),
    }

    // wait_durable in incarnation 0 answers Durable; in incarnation 1 answers NotCaughtUp.
    let mut wait_ok = Message::new(Kind::WaitDurable, 0).with_after(pos2);
    wait_ok.after_incarnation = Some(0);
    let wait_out = conn.call(wait_ok);
    assert_eq!(
        wait_out.reply,
        Reply::Durable {
            incarnation: 0,
            position: pos2,
        }
    );

    let mut wait_future = Message::new(Kind::WaitDurable, 0).with_after(pos1);
    wait_future.after_incarnation = Some(1);
    match conn.call(wait_future).reply {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::NotCaughtUp);
            assert_eq!(refusal.incarnation, Some(0));
        }
        other => panic!("expected NotCaughtUp, got {other:?}"),
    }

    // boundaries returns an empty list at incarnation 0.
    let bounds = Message::new(Kind::Boundaries, 0).with_after(Position {
        partition: 0,
        lsn: Lsn::ZERO,
    });
    assert_eq!(
        conn.call(bounds).reply,
        Reply::Boundaries {
            boundaries: Vec::new(),
        }
    );

    drop(conn);
    server.shutdown();
    runtime.shutdown();
}

const MS: u64 = 1_000_000;
const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([11; 16]);
const PATIENCE: Duration = Duration::from_secs(20);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct SyncGate {
    paused: Mutex<bool>,
    cut: AtomicBool,
    cv: Condvar,
}

impl SyncGate {
    fn new() -> Arc<SyncGate> {
        Arc::new(SyncGate {
            paused: Mutex::new(false),
            cut: AtomicBool::new(false),
            cv: Condvar::new(),
        })
    }

    fn pause(&self) {
        *lock(&self.paused) = true;
    }

    fn resume(&self) {
        *lock(&self.paused) = false;
        self.cv.notify_all();
    }

    fn cut(&self) {
        self.cut.store(true, Ordering::SeqCst);
        *lock(&self.paused) = false;
        self.cv.notify_all();
    }

    fn check_cut(&self) -> io::Result<()> {
        if self.cut.load(Ordering::SeqCst) {
            return Err(io::Error::other("simulated power cut"));
        }
        Ok(())
    }

    fn wait(&self) -> io::Result<()> {
        self.check_cut()?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut paused = lock(&self.paused);
        while *paused {
            if self.cut.load(Ordering::SeqCst) {
                return Err(io::Error::other("simulated power cut"));
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            paused = match self.cv.wait_timeout(paused, deadline - now) {
                Ok((guard, _)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
        self.check_cut()
    }
}

struct ResumeOnDrop(Arc<SyncGate>);

impl Drop for ResumeOnDrop {
    fn drop(&mut self) {
        self.0.resume();
    }
}

struct GateDir {
    inner: Arc<dyn Dir>,
    gate: Arc<SyncGate>,
}

impl GateDir {
    fn over(inner: Arc<dyn Dir>, gate: &Arc<SyncGate>) -> Arc<dyn Dir> {
        Arc::new(GateDir {
            inner,
            gate: gate.clone(),
        })
    }

    fn file(&self, inner: Box<dyn File>) -> Box<dyn File> {
        Box::new(GateFile {
            inner,
            gate: self.gate.clone(),
        })
    }
}

impl Dir for GateDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.file(self.inner.open(name)?))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.gate.check_cut()?;
        Ok(self.file(self.inner.create(name)?))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.gate.check_cut()?;
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.gate.check_cut()?;
        self.inner.rename(from, to)
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        self.gate.check_cut()?;
        self.inner.link_into(name, subdir, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.gate.wait()?;
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(GateDir::over(self.inner.subdir(name)?, &self.gate))
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(self
            .inner
            .open_subdir(name)?
            .map(|dir| GateDir::over(dir, &self.gate)))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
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
        self.gate.check_cut()?;
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.gate.wait()?;
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.gate.check_cut()?;
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.gate.wait()?;
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

enum NetNode {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

struct Net {
    nodes: Mutex<Vec<NetNode>>,
}

impl Net {
    fn new(n: usize) -> Arc<Net> {
        Arc::new(Net {
            nodes: Mutex::new((0..n).map(|_| NetNode::Waiting(VecDeque::new())).collect()),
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
        let waiting = {
            let mut nodes = lock(&self.net.nodes);
            let slot = &mut nodes[usize::from(self.me)];
            let NetNode::Waiting(waiting) =
                std::mem::replace(slot, NetNode::Running(inbound.clone()))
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
                Some(NetNode::Running(inbound)) => inbound.clone(),
                Some(NetNode::Waiting(waiting)) if waiting.len() < 4096 => {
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
        lock(&self.net.nodes)[usize::from(self.me)] = NetNode::Stopped;
    }
}

fn fast_tuning(c: &mut ReplicaConfig) {
    c.heartbeat = 25 * MS;
    c.election_timeout = 500 * MS;
    c.request_timeout = 50 * MS;
    c.max_batches = 64;
    c.release_step = 4;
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

fn warm_leader(nodes: &[Runtime<Ledger>]) -> usize {
    let deadline = Instant::now() + PATIENCE;
    let mut at = 0usize;
    loop {
        assert!(Instant::now() < deadline, "no primary answered warm-up");
        match nodes[at]
            .handle()
            .command_with(
                Origin::key("alice"),
                None,
                Command::Deposit(1),
                Some(Promise::Replicated),
            )
            .wait_timeout(PATIENCE)
            .unwrap_or_else(|_| panic!("warm-up call timed out"))
        {
            Outcome::Accepted {
                reply: Balance(_), ..
            } => return at,
            Outcome::Refused(r)
                if matches!(
                    r.code,
                    RefusalCode::NotLeader | RefusalCode::Overloaded | RefusalCode::Stopped
                ) =>
            {
                if r.code == RefusalCode::NotLeader
                    && let Some(leader) = r.leader
                    && usize::from(leader) != at
                    && usize::from(leader) < nodes.len()
                {
                    at = usize::from(leader);
                } else {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            other => panic!("unexpected warm-up outcome: {other:?}"),
        }
    }
}

#[test]
fn with_the_mode_on_a_replicated_answer_comes_back_over_the_wire_as_replicated_and_the_default_reaches_only_a_capable_client()
 {
    let gate = SyncGate::new();
    let net = Net::new(3);
    let disks: Vec<SimDisk> = (0..3)
        .map(|i| {
            let d = SimDisk::new(100 + i as u64, SimClock::new(0));
            d.set_faults(Faults {
                latency: (0, 0),
                ..Faults::default()
            });
            d
        })
        .collect();
    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(41, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = fast_tuning;
            gcfg.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::Majority,
                max_unsynced_bytes: 8 << 20,
                max_unsynced_age: 5_000 * MS,
            };
            gcfg.default_promise = Promise::Replicated;
            Runtime::builder(Ledger)
                .partitions(1)
                .configure(|c: &mut RuntimeConfig| {
                    c.snapshot_every = 0;
                })
                .storage(DirStorage::new(GateDir::over(
                    disks[usize::from(me)].dir("node"),
                    &gate,
                )))
                .group(gcfg, net.links(me))
                .start()
                .expect("start memory-acks replica")
        })
        .collect();
    let _resume = ResumeOnDrop(gate.clone());

    // Warm up exposure on every member while disk syncs are open so no
    // superblock write is pending when we pause disk syncs below.
    let leader = warm_leader(&nodes);
    wait_until("all three replicas exposed and durably caught up", || {
        let all_exposed = nodes
            .iter()
            .all(|n| n.memory_stats(0).is_some_and(|s| s.exposed));
        if !all_exposed {
            let _ = nodes[leader]
                .handle()
                .command_with(
                    Origin::key("alice"),
                    None,
                    Command::Deposit(1),
                    Some(Promise::Replicated),
                )
                .wait_timeout(PATIENCE);
        }
        nodes.iter().all(|n| {
            n.memory_stats(0).is_some_and(|s| {
                s.active
                    && s.exposed
                    && s.commit >= Lsn(1)
                    && s.commit == s.commit_mem
                    && s.unsynced_batches == 0
            })
        })
    });

    // Start the native server on the leader with default configuration (CAP_PROMISE on).
    let server = Server::builder(&nodes[leader])
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    let mut capable = RawConn::connect(addr, CAP_PROMISE);
    assert_ne!(capable.codec.capabilities() & CAP_PROMISE, 0);
    let mut no_promise_v2 = RawConn::connect(addr, 0);
    assert_eq!(no_promise_v2.codec.capabilities() & CAP_PROMISE, 0);
    let mut v1 = RawConn::connect_v1(addr);

    // Pause disk syncs across all three replicas so memory commit advances
    // ahead of durable commit deterministically.
    gate.pause();

    // 1. Capable client with explicit Promise::Replicated resolves ahead of durable commit.
    let mut cmd_explicit = Message::command(0, "deposit", "alice", "5");
    cmd_explicit.promise = Some(Promise::Replicated);
    let out_exp = capable.call(cmd_explicit);
    let pos_exp = match &out_exp.reply {
        Reply::Accepted { position, .. } => *position,
        other => panic!("expected Accepted for explicit replicated command, got {other:?}"),
    };
    let prom_exp = out_exp
        .promised
        .expect("capable client reply must be wrapped");
    assert_eq!(prom_exp.incarnation, 0);
    assert!(
        prom_exp.durable_through < pos_exp.lsn,
        "expected durable_through < pos.lsn while disks are paused, got {prom_exp:?} vs {pos_exp:?}"
    );
    assert_eq!(out_exp.promise(), Some(Promise::Replicated));

    // 2. Capable client leaving the promise bit clear takes the group's
    //    default_promise (Replicated) while disks are still paused.
    let mut cmd_default = Message::command(0, "deposit", "alice", "7");
    cmd_default.promise = None;
    let out_def = capable.call(cmd_default);
    let pos_def = match &out_def.reply {
        Reply::Accepted { position, .. } => *position,
        other => panic!("expected Accepted for default replicated command, got {other:?}"),
    };
    let prom_def = out_def
        .promised
        .expect("capable client default reply must be wrapped");
    assert_eq!(prom_def.incarnation, 0);
    assert!(
        prom_def.durable_through < pos_def.lsn,
        "expected default promise to resolve Replicated for capable client, got {prom_def:?} vs {pos_def:?}"
    );
    assert_eq!(out_def.promise(), Some(Promise::Replicated));

    // 3. Non-capable v2 (no CAP_PROMISE) and v1 (no hello) clients sending
    //    default commands MUST NOT receive the group's Replicated default:
    //    even after a subsequent Replicated probe pulls commit_mem past both
    //    records, both non-capable clients must wait for durable commit.
    let cmds_before = nodes[leader]
        .handle()
        .stats_snapshot(0)
        .expect("leader stats")
        .engine
        .commands;
    let v2_id = no_promise_v2.send(Message::command(0, "deposit", "alice", "3"));
    let v1_id = v1.send(Message::command(0, "deposit", "alice", "4"));
    wait_until("v2 and v1 commands accepted by leader engine", || {
        nodes[leader]
            .handle()
            .stats_snapshot(0)
            .is_some_and(|s| s.engine.commands >= cmds_before + 2)
    });
    let mut cmd_probe = Message::command(0, "deposit", "alice", "1");
    cmd_probe.promise = Some(Promise::Replicated);
    let out_probe = capable.call(cmd_probe);
    let pos_probe = match &out_probe.reply {
        Reply::Accepted { position, .. } => *position,
        other => panic!("expected Accepted for replicated probe, got {other:?}"),
    };
    let prom_probe = out_probe
        .promised
        .expect("capable probe reply must be wrapped");
    assert!(pos_probe.lsn.0 >= pos_def.lsn.0 + 3);
    assert!(prom_probe.durable_through < pos_def.lsn);
    assert_eq!(out_probe.promise(), Some(Promise::Replicated));
    no_promise_v2.expect_no_reply(Duration::from_millis(25));
    v1.expect_no_reply(Duration::from_millis(25));

    // 4. wait_durable for pos_probe also stays blocked while disks are paused.
    let mut wait_req = Message::new(Kind::WaitDurable, 0).with_after(pos_probe);
    wait_req.after_incarnation = Some(0);
    let wait_id = capable.send(wait_req);
    capable.expect_no_reply(Duration::from_millis(25));

    // Release disk syncs: durable commit catches up, releasing v2, v1, and wait_durable.
    gate.resume();

    let out_v2 = no_promise_v2.recv(v2_id);
    assert!(matches!(out_v2.reply, Reply::Accepted { .. }), "{out_v2:?}");
    assert_eq!(
        out_v2.promised, None,
        "non-capable v2 reply must stay unwrapped"
    );

    let out_v1 = v1.recv(v1_id);
    assert!(matches!(out_v1.reply, Reply::Accepted { .. }), "{out_v1:?}");
    assert_eq!(out_v1.promised, None, "v1 reply must stay unwrapped");

    let out_wait = capable.recv(wait_id);
    assert_eq!(
        out_wait.reply,
        Reply::Durable {
            incarnation: 0,
            position: pos_probe,
        }
    );

    // Follow-up reply on capable client now reports durable_through >= pos_probe.lsn.
    let mut q_after = Message::query(0, "balance", "alice", "").with_after(pos_probe);
    q_after.after_incarnation = Some(0);
    let out_q = capable.call(q_after);
    let prom_q = out_q.promised.expect("capable query reply must be wrapped");
    assert_eq!(prom_q.incarnation, 0);
    assert!(prom_q.durable_through >= pos_probe.lsn);
    assert_eq!(out_q.promise(), Some(Promise::Durable));

    drop(v1);
    drop(no_promise_v2);
    drop(capable);
    server.shutdown();
    for node in nodes {
        node.shutdown();
    }
}

struct SwitchableProxy {
    addr: SocketAddr,
    upstream: Arc<Mutex<SocketAddr>>,
    stop: Arc<AtomicBool>,
    conns: Arc<Mutex<Vec<TcpStream>>>,
}

impl SwitchableProxy {
    fn start(initial: SocketAddr) -> Self {
        let listener = TcpListener::bind(local()).unwrap();
        let addr = listener.local_addr().unwrap();
        let upstream = Arc::new(Mutex::new(initial));
        let stop = Arc::new(AtomicBool::new(false));
        let conns: Arc<Mutex<Vec<TcpStream>>> = Arc::new(Mutex::new(Vec::new()));

        let up_c = upstream.clone();
        let stop_c = stop.clone();
        let conns_c = conns.clone();
        std::thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_c.load(Ordering::Acquire) {
                    break;
                }
                let Ok(client_stream) = incoming else {
                    break;
                };
                let target = *lock(&up_c);
                let Ok(server_stream) = TcpStream::connect(target) else {
                    continue;
                };
                let _ = client_stream.set_nodelay(true);
                let _ = server_stream.set_nodelay(true);
                if let (Ok(c_clone), Ok(s_clone)) =
                    (client_stream.try_clone(), server_stream.try_clone())
                {
                    let mut list = lock(&conns_c);
                    list.push(c_clone);
                    list.push(s_clone);
                }
                if let (Ok(mut c_read), Ok(mut s_write)) =
                    (client_stream.try_clone(), server_stream.try_clone())
                {
                    std::thread::spawn(move || {
                        let _ = io::copy(&mut c_read, &mut s_write);
                        let _ = s_write.shutdown(std::net::Shutdown::Both);
                    });
                }
                let mut s_read = server_stream;
                let mut c_write = client_stream;
                std::thread::spawn(move || {
                    let _ = io::copy(&mut s_read, &mut c_write);
                    let _ = c_write.shutdown(std::net::Shutdown::Both);
                });
            }
        });

        Self {
            addr,
            upstream,
            stop,
            conns,
        }
    }

    fn switch_to(&self, next: SocketAddr) {
        *lock(&self.upstream) = next;
        for sock in lock(&self.conns).drain(..) {
            let _ = sock.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl Drop for SwitchableProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        for sock in lock(&self.conns).drain(..) {
            let _ = sock.shutdown(std::net::Shutdown::Both);
        }
    }
}

#[test]
fn promise_requests_and_automatic_loss_detection_work_behind_acl_and_refuse_when_uncovered() {
    let now_ns = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    )
    .unwrap();
    let keys = Keys::new(1, &[0x5Au8; 32]).unwrap();
    let alice_token = issue(
        &keys,
        &Claims::new("alice", Timestamp(now_ns + 3_600_000_000_000))
            .unwrap()
            .with_id(TokenId::new([7u8; 16]))
            .with_issued_at(Timestamp(now_ns)),
    );

    // 1. Server with an Acl that covers COMMAND | QUERY only must refuse
    //    `wait_durable` and `boundaries` with `RefusalCode::Forbidden`.
    {
        let rt_restricted = Runtime::builder(Ledger)
            .memory()
            .partitions(1)
            .start()
            .unwrap();
        let auth = TokenAuth::new(keys.clone()).failure_limit(None);
        let acl_no_promise = Acl::new()
            .allow(
                Who::Authenticated,
                Kinds::COMMAND | Kinds::QUERY,
                Names::Any,
            )
            .unwrap();
        let srv_restricted = Server::builder(&rt_restricted)
            .checks(move |_| {
                Checks::new()
                    .with(Slot::Authenticate, Box::new(auth.clone()))
                    .with(Slot::Authorize, Box::new(acl_no_promise.clone()))
            })
            .listen(Protocol::Native, local())
            .start()
            .unwrap();
        let mut c = Client::connect(srv_restricted.addr(Protocol::Native).unwrap()).unwrap();
        c.set_read_timeout(Some(PATIENCE)).unwrap();
        c.set_credential(alice_token.clone());

        let pos = match c.command("deposit", "alice", "10").unwrap() {
            Reply::Accepted { position, .. } => position,
            other => panic!("expected Accepted, got {other:?}"),
        };
        let wd_err = c
            .wait_durable(Incarnation(0), pos.lsn)
            .expect_err("wait_durable without rule must be refused");
        match wd_err
            .get_ref()
            .and_then(|e| e.downcast_ref::<ClientError>())
        {
            Some(ClientError::Refused(r)) => assert_eq!(r.code, RefusalCode::Forbidden),
            other => {
                panic!("expected Refused(Forbidden) for wait_durable, got {other:?} ({wd_err})")
            }
        }
        let bd_err = c
            .boundaries(None)
            .expect_err("boundaries without rule must be refused");
        match bd_err
            .get_ref()
            .and_then(|e| e.downcast_ref::<ClientError>())
        {
            Some(ClientError::Refused(r)) => assert_eq!(r.code, RefusalCode::Forbidden),
            other => panic!("expected Refused(Forbidden) for boundaries, got {other:?} ({bd_err})"),
        }

        drop(c);
        srv_restricted.shutdown();
        rt_restricted.shutdown();
    }

    // 2. Real 3-node memory-acks cluster behind `TokenAuth` +
    //    `Acl::new().allow(Who::Authenticated, Kinds::ALL, Names::Any)`:
    //    `wait_durable` and `boundaries` succeed, and after a simulated power
    //    cut loses a memory-acknowledged `Replicated` write and opens
    //    incarnation 1, `Client`'s automatic boundary fetch succeeds behind the
    //    Acl and reports `ClientEvent::Lost`!
    let gate = SyncGate::new();
    let net1 = Net::new(3);
    let disks: Vec<SimDisk> = (0..3)
        .map(|i| {
            let d = SimDisk::new(353 + i as u64, SimClock::new(0));
            d.set_faults(Faults {
                latency: (0, 0),
                ..Faults::default()
            });
            d
        })
        .collect();
    let nodes1: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(353, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = fast_tuning;
            gcfg.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::All,
                max_unsynced_bytes: 8 << 20,
                max_unsynced_age: 5_000 * MS,
            };
            gcfg.on_loss = OnLoss::Operator;
            gcfg.default_promise = Promise::Replicated;
            Runtime::builder(Ledger)
                .partitions(1)
                .configure(|c: &mut RuntimeConfig| {
                    c.snapshot_every = 16;
                })
                .storage(DirStorage::new(GateDir::over(
                    disks[usize::from(me)].dir("node"),
                    &gate,
                )))
                .group(gcfg, net1.links(me))
                .start()
                .expect("start phase 1 replica")
        })
        .collect();
    let _resume = ResumeOnDrop(gate.clone());

    let leader1 = warm_leader(&nodes1);
    wait_until("all three replicas exposed and durably caught up", || {
        let all_exposed = nodes1
            .iter()
            .all(|n| n.memory_stats(0).is_some_and(|s| s.exposed));
        if !all_exposed {
            let _ = nodes1[leader1]
                .handle()
                .command_with(
                    Origin::key("alice"),
                    None,
                    Command::Deposit(1),
                    Some(Promise::Replicated),
                )
                .wait_timeout(PATIENCE);
        }
        nodes1.iter().all(|n| {
            n.memory_stats(0).is_some_and(|s| {
                s.active
                    && s.exposed
                    && s.commit >= Lsn(1)
                    && s.commit == s.commit_mem
                    && s.unsynced_batches == 0
            })
        })
    });
    let durable_before_cut = nodes1[leader1].memory_stats(0).unwrap().commit;

    let build_acl_server = |rt: &Runtime<Ledger>| -> Server {
        let auth = TokenAuth::new(keys.clone()).failure_limit(None);
        let acl_all = Acl::new()
            .allow(Who::Authenticated, Kinds::ALL, Names::Any)
            .unwrap();
        Server::builder(rt)
            .checks(move |_| {
                Checks::new()
                    .with(Slot::Authenticate, Box::new(auth.clone()))
                    .with(Slot::Authorize, Box::new(acl_all.clone()))
            })
            .listen(Protocol::Native, local())
            .start()
            .unwrap()
    };

    let srv1 = build_acl_server(&nodes1[leader1]);
    let proxy = SwitchableProxy::start(srv1.addr(Protocol::Native).unwrap());

    let mut client = Client::connect(proxy.addr).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    client.set_reconnect(Some(Duration::from_secs(5))).unwrap();
    client.set_credential(alice_token);

    wait_until(
        "partition 0 standby system feed is fresh for TokenAuth",
        || {
            matches!(
                client.query("balance", "alice", ""),
                Ok(Reply::Answer { .. })
            )
        },
    );

    // Both `wait_durable` and `boundaries` succeed behind `Kinds::ALL`!
    client
        .wait_durable(Incarnation(0), durable_before_cut)
        .unwrap();
    client
        .wait_durable_on("alice", 0, Incarnation(0), durable_before_cut)
        .unwrap();
    assert_eq!(client.boundaries(None).unwrap(), Vec::new());
    assert_eq!(client.boundaries_on("alice", 0, None).unwrap(), Vec::new());

    // Pause disk syncs and accept a memory-replicated write above `durable_before_cut`.
    gate.pause();
    let rep_ans = client
        .call_with(
            Message::command(0, "deposit", "alice", "50"),
            Promise::Replicated,
        )
        .unwrap();
    let lost_pos = match rep_ans.reply {
        Reply::Accepted { position, .. } => position,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert!(lost_pos.lsn > durable_before_cut);
    assert_eq!(client.kept_answers(), 1);

    // Simulate power cut across all three replicas before `lost_pos` reaches disk.
    srv1.shutdown();
    gate.cut();
    for node in nodes1 {
        node.shutdown();
    }
    for disk in &disks {
        disk.crash();
    }

    // Restart all three replicas and waive the memory loss into incarnation 1.
    let net2 = Net::new(3);
    let nodes2: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(353, me, 3, GROUP_SEED);
            gcfg.new_group = false;
            gcfg.tune = fast_tuning;
            gcfg.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::All,
                max_unsynced_bytes: 8 << 20,
                max_unsynced_age: 5_000 * MS,
            };
            gcfg.on_loss = OnLoss::Operator;
            gcfg.default_promise = Promise::Replicated;
            Runtime::builder(Ledger)
                .partitions(1)
                .configure(|c: &mut RuntimeConfig| {
                    c.snapshot_every = 16;
                })
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .group(gcfg, net2.links(me))
                .start()
                .expect("start phase 2 replica")
        })
        .collect();
    wait_until("restarted replicas waive memory loss", || {
        let mut all_done = true;
        for n in &nodes2 {
            let lost = n.memory_stats(0).is_some_and(|s| s.lost_memory);
            if lost && n.accept_loss(0).is_err() {
                all_done = false;
            }
        }
        all_done
    });
    wait_until("incarnation 1 opens across group", || {
        nodes2.iter().all(|n| {
            n.memory_stats(0)
                .is_some_and(|s| s.incarnation == 1 && !s.lost_memory)
        })
    });
    let leader2 = warm_leader(&nodes2);

    let srv2 = build_acl_server(&nodes2[leader2]);
    proxy.switch_to(srv2.addr(Protocol::Native).unwrap());

    // Deliver a query in incarnation 1: `Client` reconnects, receives the reply
    // in incarnation 1, automatically sends `Kind::Boundaries` behind the Acl,
    // and emits `ClientEvent::Lost` for `lost_pos`!
    wait_until(
        "restarted server standby system feed is fresh and query answers",
        || {
            matches!(
                client.query("balance", "alice", ""),
                Ok(Reply::Answer { .. })
            )
        },
    );
    assert_eq!(
        client.kept_answers(),
        0,
        "kept Replicated answer must be resolved via Boundaries behind Acl"
    );
    assert_eq!(
        client.take_events(),
        vec![NativeClientEvent::Lost {
            incarnation: 0,
            boundary: durable_before_cut,
            lsn: lost_pos.lsn,
        }]
    );

    drop(client);
    drop(proxy);
    srv2.shutdown();
    for node in nodes2 {
        node.shutdown();
    }
}
