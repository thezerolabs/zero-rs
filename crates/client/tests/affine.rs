//! Real-server integration tests for [`Client::attach`] and [`AffineClient`].
//!
//! Covers key-to-partition connection routing, fallback to one ordinary
//! connection when the server does not advertise `CAP_AFFINE`, non-error
//! refused `ATTACH` with cooldown backoff, reconnect attaching before
//! re-sending (and preserving push resume), lazy recreation after server idle
//! close, ordinary-connection fallback for oversized requests and blobs, and
//! TLS attachment (when feature `tls` is enabled).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_client::{
    AffineClient, BatchCmd, BlobRef, Client, ClientError, DEFAULT_ATTACH_BACKOFF, IdemKey, Kind,
    Lsn, MAX_ATTACH_BACKOFF, Message, Outbound, PartitionId, Place, Position, RefusalCode, Reply,
};
use zr_blob::MemBlobStore;
use zr_core::{Log, RoutingSeed, SnapshotStore, StoreError};
use zr_runtime::{DirStorage, Handle, Outcome, Runtime, RuntimeError, Storage};
use zr_server::{Check, CheckCtx, Checks, Protocol, Server, ServerConfig, Slot, Verdict};
use zr_testkit::ledger::{Command, Query};
use zr_testkit::{Ledger, MemLog};
use zr_wire::PREFACE;
use zr_wire::frame::{self, ClientFrame, ClientHello, Direction, FrameDecoder, FrameLimits};

const PATIENCE: Duration = Duration::from_secs(20);
const TICK: Duration = Duration::from_millis(5);
const KEEPALIVE: Duration = Duration::from_millis(100);
const PONG_WAIT: Duration = Duration::from_millis(400);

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

fn within<T: Send + 'static>(call: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(call());
    });
    rx.recv_timeout(PATIENCE)
        .expect("blocking call did not finish in time")
}

fn number(body: &[u8]) -> u64 {
    std::str::from_utf8(body).unwrap().parse().unwrap()
}

/// Finds a short ASCII key owned by `target` partition under `handle`.
fn key_for(handle: &Handle<Ledger>, target: PartitionId) -> String {
    for i in 0..100_000u32 {
        let key = format!("acct-{i}");
        if handle.partition_of(key.as_bytes()) == target {
            return key;
        }
    }
    panic!("could not find routing key for partition {target}");
}

/// Finds a short ASCII key owned by `target` partition, starting search at
/// `start_idx` so callers can pick distinct keys on the same partition.
fn distinct_key_for(handle: &Handle<Ledger>, target: PartitionId, start_idx: u32) -> String {
    for i in start_idx..100_000u32 {
        let key = format!("acct-{i}");
        if handle.partition_of(key.as_bytes()) == target {
            return key;
        }
    }
    panic!("could not find distinct routing key for partition {target}");
}

/// One client-to-server native frame recorded by [`RecordingProxy`].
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
        keys: Vec<String>,
        max_payload_len: usize,
    },
    StoreBlob {
        len: usize,
    },
    LoadBlob,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Pass {
    Forward,
    Hold,
    Drop,
}

struct ProxyShared {
    upstream: Mutex<SocketAddr>,
    to_server: Mutex<Pass>,
    to_client: Mutex<Pass>,
    hold_new: AtomicBool,
    cut: Mutex<Vec<Arc<AtomicBool>>>,
    close: Mutex<Vec<Arc<AtomicBool>>>,
    accepted: AtomicUsize,
    conn_server_eofs: Mutex<Vec<bool>>,
    conns: Mutex<Vec<Vec<SeenFrame>>>,
    stop: AtomicBool,
}

/// Per-connection frame-recording TCP proxy that can hold replies, cut active
/// links, pause new accepts, and re-point at a restarted server.
struct RecordingProxy {
    addr: SocketAddr,
    shared: Arc<ProxyShared>,
    accept_thread: Option<thread::JoinHandle<()>>,
}

impl RecordingProxy {
    fn start(upstream: SocketAddr) -> RecordingProxy {
        let listener = TcpListener::bind(local()).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::new(ProxyShared {
            upstream: Mutex::new(upstream),
            to_server: Mutex::new(Pass::Forward),
            to_client: Mutex::new(Pass::Forward),
            hold_new: AtomicBool::new(false),
            cut: Mutex::new(Vec::new()),
            close: Mutex::new(Vec::new()),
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
                        let cut = Arc::new(AtomicBool::new(false));
                        {
                            let mut cuts = lock(&accepting.cut);
                            if cuts.len() <= conn_idx {
                                cuts.resize_with(conn_idx + 1, || Arc::new(AtomicBool::new(false)));
                            }
                            cuts[conn_idx] = Arc::clone(&cut);
                        }
                        let close = Arc::new(AtomicBool::new(false));
                        {
                            let mut closes = lock(&accepting.close);
                            if closes.len() <= conn_idx {
                                closes
                                    .resize_with(conn_idx + 1, || Arc::new(AtomicBool::new(false)));
                            }
                            closes[conn_idx] = Arc::clone(&close);
                        }
                        let shared = Arc::clone(&accepting);
                        workers.push(thread::spawn(move || {
                            proxy_link(conn_idx, client, shared, cut, close)
                        }));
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

    fn close_attached(&self, partition: PartitionId) {
        let idx = {
            let conns = lock(&self.shared.conns);
            conns
                .iter()
                .enumerate()
                .rev()
                .find(|(_, frames)| frames.contains(&SeenFrame::Attach(partition)))
                .map(|(idx, _)| idx)
                .unwrap_or_else(|| panic!("no proxy connection attached to partition {partition}"))
        };
        let closes = lock(&self.shared.close);
        closes[idx].store(true, Ordering::SeqCst);
    }

    fn set(&self, to_server: Pass, to_client: Pass) {
        *lock(&self.shared.to_server) = to_server;
        *lock(&self.shared.to_client) = to_client;
    }

    fn hold_new(&self, hold: bool) {
        self.shared.hold_new.store(hold, Ordering::SeqCst);
    }

    fn point_at(&self, upstream: SocketAddr) {
        *lock(&self.shared.upstream) = upstream;
    }

    fn cut(&self) {
        for flag in lock(&self.shared.cut).iter() {
            flag.store(true, Ordering::SeqCst);
        }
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
            .filter(|f| matches!(f, SeenFrame::Attach(p) if *p == partition))
            .count()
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

fn proxy_link(
    conn_idx: usize,
    client: TcpStream,
    shared: Arc<ProxyShared>,
    cut: Arc<AtomicBool>,
    close: Arc<AtomicBool>,
) {
    while shared.hold_new.load(Ordering::SeqCst) {
        if shared.stop.load(Ordering::SeqCst) {
            return;
        }
        thread::sleep(TICK);
    }
    let upstream = *lock(&shared.upstream);
    let Ok(server) = TcpStream::connect(upstream) else {
        return;
    };
    let (client_in, server_out) = (client.try_clone().unwrap(), server.try_clone().unwrap());
    let up = {
        let shared = Arc::clone(&shared);
        let cut = Arc::clone(&cut);
        let close = Arc::clone(&close);
        thread::spawn(move || {
            proxy_pump(conn_idx, client_in, server_out, &shared, &cut, &close, true)
        })
    };
    proxy_pump(conn_idx, server, client, &shared, &cut, &close, false);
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
            other => panic!("unexpected parsed attach frame: {other:?}"),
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
                let mut keys = Vec::with_capacity(messages.len());
                let mut max_payload_len = 0usize;
                for msg in messages {
                    max_payload_len = max_payload_len.max(msg.payload.len());
                    keys.push(String::from_utf8_lossy(&msg.key).into_owned());
                }
                SeenFrame::MessageBatch {
                    keys,
                    max_payload_len,
                }
            }
            other => panic!("unexpected parsed message batch frame: {other:?}"),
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
    cut: &AtomicBool,
    close: &AtomicBool,
    up: bool,
) {
    from.set_read_timeout(Some(TICK)).unwrap();
    let mut decoder = FrameDecoder::new(Direction::ToServer, FrameLimits::default());
    let mut preface = PREFACE.len();
    let mut held = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let pass = || {
        if cut.load(Ordering::SeqCst) {
            Pass::Drop
        } else if up {
            *lock(&shared.to_server)
        } else {
            *lock(&shared.to_client)
        }
    };
    while !shared.stop.load(Ordering::SeqCst) {
        if close.load(Ordering::SeqCst) {
            let _ = to.shutdown(Shutdown::Both);
            let _ = from.shutdown(Shutdown::Both);
            if !up {
                lock(&shared.conn_server_eofs)[conn_idx] = true;
            }
            return;
        }
        let now = pass();
        if now == Pass::Forward && !held.is_empty() {
            if to.write_all(&held).is_err() {
                return;
            }
            held.clear();
        }
        if now == Pass::Drop {
            held.clear();
        }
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
            if !cut.load(Ordering::SeqCst) {
                let _ = to.shutdown(Shutdown::Write);
            }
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
        match pass() {
            Pass::Forward if held.is_empty() => {
                if to.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
            Pass::Forward | Pass::Hold => held.extend_from_slice(&buf[..n]),
            Pass::Drop => {}
        }
    }
}

/// Multi-partition in-memory storage that outlives a runtime so tests can
/// restart servers cleanly on the same logs.
struct KeptLogs {
    logs: Vec<MemLog>,
}

impl Storage for KeptLogs {
    fn check_partitions(&mut self, _partitions: u32) -> Result<(), StoreError> {
        Ok(())
    }

    fn log(&mut self, partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        Ok(Box::new(self.logs[partition as usize].reopen()))
    }

    fn snapshots(
        &mut self,
        _partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        Ok(None)
    }

    fn lock(&mut self) -> Result<Option<zr_runtime::DirLock>, RuntimeError> {
        Ok(None)
    }

    fn runs(
        &mut self,
        _build: &mut dyn FnMut(&zr_runtime::RunBook) -> zr_runtime::RunEntry,
    ) -> Result<Option<zr_runtime::RunBook>, StoreError> {
        Ok(None)
    }
}

struct LiveMulti {
    runtime: Runtime<Ledger>,
    server: Server,
}

impl LiveMulti {
    fn start(logs: &[MemLog], configure: impl FnOnce(&mut ServerConfig)) -> LiveMulti {
        let partitions = logs.len() as u32;
        let runtime = Runtime::builder(Ledger)
            .partitions(partitions)
            .storage(KeptLogs {
                logs: logs.to_vec(),
            })
            .start()
            .unwrap();
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, local())
            .tell_routing(0)
            .configure(configure)
            .start()
            .unwrap();
        LiveMulti { runtime, server }
    }

    fn addr(&self) -> SocketAddr {
        self.server.addr(Protocol::Native).unwrap()
    }

    fn handle(&self) -> Handle<Ledger> {
        self.runtime.handle()
    }

    fn deposit(&self, account: &str, amount: u64) {
        match self
            .runtime
            .handle()
            .command(account.to_owned(), Command::Deposit(amount))
            .wait()
        {
            Outcome::Accepted { .. } => {}
            other => panic!("expected Accepted, got {other:?}"),
        }
    }

    fn balance(&self, account: &str) -> u64 {
        match self
            .runtime
            .handle()
            .query(account.to_owned(), Query::Balance)
            .wait()
        {
            Outcome::Answer { answer, .. } => answer.0,
            other => panic!("expected Answer, got {other:?}"),
        }
    }

    fn stop(self) {
        self.server.shutdown();
        self.runtime.shutdown();
    }
}

/// Simple server check that prefixes every message's routing key with a tenant
/// prefix, exercising [`AffineClient::set_key_rewrite`] and
/// [`AffineClient::misrouted`].
struct PrefixKeyCheck {
    prefix: Vec<u8>,
}

impl Check for PrefixKeyCheck {
    fn name(&self) -> &'static str {
        "prefix-key"
    }

    fn check(&mut self, message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
        let mut rewritten = Vec::with_capacity(self.prefix.len() + message.key.len());
        rewritten.extend_from_slice(&self.prefix);
        rewritten.extend_from_slice(&message.key);
        message.key = Bytes::from(rewritten);
        Verdict::Pass
    }
}

#[test]
fn a_command_goes_over_the_connection_of_its_keys_partition() {
    let seed = RoutingSeed::from_bytes(*b"affine-seed-0001");
    let runtime = Runtime::builder(Ledger)
        .partitions(4)
        .storage(DirStorage::memory().routing_seed(seed))
        .start()
        .unwrap();
    let handle = runtime.handle();
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .listen(Protocol::Native, local())
        .tell_routing(0)
        .start()
        .unwrap();
    let proxy = RecordingProxy::start(server.addr(Protocol::Native).unwrap());

    let keys: Vec<String> = (0..4).map(|p| key_for(&handle, p)).collect();
    let mut affine = AffineClient::connect(proxy.addr()).unwrap();
    assert!(affine.is_affine());
    assert_eq!(affine.partitions(), Some(4));
    assert_eq!(affine.attached_count(), 0, "attachments must be lazy");
    assert_eq!(proxy.accepted(), 1);

    // First command on partition 0 opens and attaches only partition 0.
    let r = affine.command("deposit", keys[0].clone(), "10").unwrap();
    assert!(
        matches!(r, Reply::Accepted { position, .. } if position.partition == 0),
        "{r:?}"
    );
    assert_eq!(affine.attached_count(), 1);
    assert!(affine.is_attached(0));
    assert!(!affine.is_attached(1));

    // Commands for all 4 partitions lazily attach each owning partition and
    // run with zero cross-thread hand-offs and zero wake-ups.
    for (p, key) in keys.iter().enumerate() {
        let pid = p as PartitionId;
        // Warm up the partition connection once.
        let warm = affine.command("deposit", key.clone(), "1").unwrap();
        assert!(
            matches!(warm, Reply::Accepted { position, .. } if position.partition == pid),
            "{warm:?}"
        );
        let before = handle.path_counts(pid);
        for _ in 0..8 {
            let reply = affine.command("deposit", key.clone(), "1").unwrap();
            assert!(
                matches!(reply, Reply::Accepted { position, .. } if position.partition == pid),
                "{reply:?}"
            );
        }
        let after = handle.path_counts(pid);
        assert_eq!(
            after.total_handoffs() - before.total_handoffs(),
            0,
            "partition {pid} attached commands must cross 0 threads"
        );
        assert_eq!(
            after.total_wakeups() - before.total_wakeups(),
            0,
            "partition {pid} attached commands must wake 0 threads"
        );
    }

    assert_eq!(affine.attached_count(), 4);
    assert_eq!(affine.misrouted(), 0);
    // 1 ordinary + 4 partition-attached connections.
    assert_eq!(proxy.accepted(), 5);

    // Verify per-connection frames on the proxy: each partition connection
    // sent ATTACH(p) and carried only keys belonging to partition p.
    let recorded = proxy.snapshot();
    for p in 0..4u32 {
        let conn = recorded
            .iter()
            .find(|frames| frames.contains(&SeenFrame::Attach(p)))
            .unwrap_or_else(|| panic!("missing connection attached to partition {p}"));
        let msg_keys: Vec<&str> = conn
            .iter()
            .filter_map(|f| match f {
                SeenFrame::Message { key, .. } => Some(key.as_str()),
                _ => None,
            })
            .collect();
        assert!(
            !msg_keys.is_empty(),
            "attached connection for partition {p} carried no messages"
        );
        for k in msg_keys {
            assert_eq!(
                handle.partition_of(k.as_bytes()),
                p,
                "connection attached to {p} carried key {k} owned by another partition"
            );
        }
    }

    // Multi-partition batch splits by owning partition, returns replies in
    // original caller order, and records zero foreign forwards.
    let batch_cmds: Vec<BatchCmd<'_>> = keys
        .iter()
        .map(|k| BatchCmd::new("deposit", k.as_str(), "2"))
        .collect();
    let batch_replies = affine.command_batch(&batch_cmds).unwrap();
    assert_eq!(batch_replies.len(), 4);
    for (p, reply) in batch_replies.iter().enumerate() {
        assert!(
            matches!(reply, Reply::Accepted { position, .. } if position.partition == p as u32),
            "batch reply {p} did not land on partition {p}: {reply:?}"
        );
    }

    // Pipeline across all 4 partitions delivers globally unique ids and zero foreign forwards.
    affine.set_autoflush(false);
    {
        let mut pipe = affine.pipeline(8);
        let mut sent_ids = BTreeSet::new();
        for key in &keys {
            for _ in 0..3 {
                let req = pipe
                    .send(Message::command(0, "deposit", key.clone(), "1"))
                    .unwrap();
                assert!(sent_ids.insert(req), "duplicate pipeline request id {req}");
            }
        }
        let mut received = 0usize;
        while pipe.in_flight() + pipe.waiting() > 0 {
            let out = pipe.recv().unwrap();
            assert!(sent_ids.remove(&out.request), "unexpected reply id {out:?}");
            assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");
            received += 1;
        }
        assert_eq!(received, 12);
        assert!(sent_ids.is_empty());
    }
    affine.set_autoflush(true);

    let rstats = server.resident_stats();
    assert_eq!(rstats.len(), 4);
    for (p, st) in rstats.iter().enumerate() {
        assert_eq!(st.partition, p as u32);
        assert_eq!(st.attached, 1);
        assert_eq!(
            st.foreign, 0,
            "partition {p} saw unexpected foreign forwards"
        );
    }
    assert_eq!(affine.misrouted(), 0);

    // Eager warming attaches all 4 partitions up front.
    let mut warmed = AffineClient::connect(server.addr(Protocol::Native).unwrap()).unwrap();
    assert_eq!(warmed.attached_count(), 0);
    assert_eq!(warmed.warm().unwrap(), 4);
    assert_eq!(warmed.attached_count(), 4);

    drop(warmed);
    drop(affine);
    drop(proxy);
    server.shutdown();
    runtime.shutdown();

    // Key-rewrite check + misrouted counter verification.
    let runtime2 = Runtime::builder(Ledger)
        .memory()
        .partitions(4)
        .start()
        .unwrap();
    let handle2 = runtime2.handle();
    let server2 = Server::builder(&runtime2)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .checks(|_| {
            Checks::new().with(
                Slot::Custom,
                Box::new(PrefixKeyCheck {
                    prefix: b"tenant-a:".to_vec(),
                }),
            )
        })
        .listen(Protocol::Native, local())
        .tell_routing(0)
        .start()
        .unwrap();

    // Find a key whose unprefixed partition differs from its prefixed partition.
    let mut mismatch_key = None;
    for i in 0..10_000u32 {
        let raw = format!("user-{i}");
        let prefixed = format!("tenant-a:{raw}");
        if handle2.partition_of(raw.as_bytes()) != handle2.partition_of(prefixed.as_bytes()) {
            mismatch_key = Some(raw);
            break;
        }
    }
    let mismatch_key = mismatch_key.expect("found key whose prefix changes partition");

    let mut rewriter = AffineClient::connect(server2.addr(Protocol::Native).unwrap()).unwrap();
    let r1 = rewriter
        .command("deposit", mismatch_key.clone(), "1")
        .unwrap();
    assert!(matches!(r1, Reply::Accepted { .. }), "{r1:?}");
    assert_eq!(
        rewriter.misrouted(),
        1,
        "without key rewrite, reply from another partition must increment misrouted"
    );

    rewriter.set_key_rewrite(|k| {
        let mut out = b"tenant-a:".to_vec();
        out.extend_from_slice(k);
        out
    });
    let before_misrouted = rewriter.misrouted();
    let r2 = rewriter
        .command("deposit", mismatch_key.clone(), "1")
        .unwrap();
    assert!(matches!(r2, Reply::Accepted { .. }), "{r2:?}");
    assert_eq!(
        rewriter.misrouted(),
        before_misrouted,
        "with matching key rewrite, misrouted must not increment"
    );

    drop(rewriter);
    server2.shutdown();
    runtime2.shutdown();
}

#[test]
fn a_server_without_the_capability_is_served_over_one_connection() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(4)
        .blobs(MemBlobStore::new())
        .start()
        .unwrap();
    let handle = runtime.handle();
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            // Default: partition attachment is off.
            c.attach_to_partitions = false;
        })
        .listen(Protocol::Native, local())
        .tell_routing(0)
        .start()
        .unwrap();
    assert!(server.resident_stats().is_empty());

    let proxy = RecordingProxy::start(server.addr(Protocol::Native).unwrap());
    let mut affine = AffineClient::connect(proxy.addr()).unwrap();
    assert!(!affine.is_affine());
    assert_eq!(affine.attached_count(), 0);
    assert_eq!(affine.warm().unwrap(), 0);
    assert_eq!(proxy.accepted(), 1);

    let keys: Vec<String> = (0..4).map(|p| key_for(&handle, p)).collect();
    for key in &keys {
        let r = affine.command("deposit", key.clone(), "5").unwrap();
        assert!(matches!(r, Reply::Accepted { .. }), "{r:?}");
        let q = affine.query("balance", key.clone(), "").unwrap();
        assert!(
            matches!(q, Reply::Answer { ref body, .. } if number(body) == 5),
            "{q:?}"
        );
    }

    let cmds: Vec<BatchCmd<'_>> = keys
        .iter()
        .map(|k| BatchCmd::new("deposit", k.as_str(), "3"))
        .collect();
    let replies = affine.command_batch(&cmds).unwrap();
    assert_eq!(replies.len(), 4);
    for reply in &replies {
        assert!(matches!(reply, Reply::Accepted { .. }), "{reply:?}");
    }

    let (sub_id, sub_reply) = affine.subscribe(keys[0].clone()).unwrap();
    assert!(
        matches!(sub_reply, Reply::Subscribed { .. }),
        "{sub_reply:?}"
    );
    let _ = handle.command(keys[0].clone(), Command::Deposit(2)).wait();
    let pushed = affine.recv().unwrap();
    assert_eq!(pushed.request, sub_id);
    assert!(matches!(pushed.reply, Reply::Push { .. }), "{pushed:?}");
    let unsub = affine.unsubscribe(sub_id, keys[0].clone()).unwrap();
    assert_eq!(unsub, Reply::Unsubscribed);

    let stored = affine.store_blob(b"ordinary-only-blob").unwrap();
    let Reply::BlobStored { blob } = stored else {
        panic!("expected BlobStored, got {stored:?}");
    };
    let loaded = affine.load_blob(&blob).unwrap();
    assert_eq!(
        loaded,
        Reply::Blob {
            blob,
            body: Bytes::from_static(b"ordinary-only-blob"),
        }
    );

    assert_eq!(
        proxy.accepted(),
        1,
        "server without CAP_AFFINE must be served over strictly one connection"
    );
    assert_eq!(
        proxy.attach_count(),
        0,
        "client must never send ATTACH when server does not advertise CAP_AFFINE"
    );

    // Direct Client::attach on a server without CAP_AFFINE fails locally with
    // InvalidInput without breaking the connection.
    let mut direct = Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
    assert!(!direct.supports_affine());
    let err = direct.attach(0).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    let ok = direct.command("deposit", keys[0].clone(), "1").unwrap();
    assert!(matches!(ok, Reply::Accepted { .. }), "{ok:?}");

    drop(direct);
    drop(affine);
    drop(proxy);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_refused_attach_is_not_an_error_and_is_not_asked_again_at_once() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let key0 = key_for(&handle, 0);
    let key1 = key_for(&handle, 1);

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

    // Fill partition 0's single attached slot.
    let mut holder = Client::connect(direct_addr).unwrap();
    assert!(holder.supports_affine());
    let held = holder.attach(0).unwrap();
    assert!(held.is_ok(), "holder must take slot 0: {held:?}");
    assert_eq!(holder.attached_partition(), Some(0));

    // Direct Client::attach on the full partition returns Ok(Attached) with a
    // refusal code (NOT an Err) and keeps serving as an ordinary connection.
    let mut direct_refused = Client::connect(direct_addr).unwrap();
    let refused_ans = direct_refused.attach(0).unwrap();
    assert_eq!(refused_ans.refusal, Some(RefusalCode::Overloaded));
    assert_eq!(direct_refused.attached_partition(), None);
    let direct_ok = direct_refused
        .command("deposit", key0.clone(), "2")
        .unwrap();
    assert!(matches!(direct_ok, Reply::Accepted { .. }), "{direct_ok:?}");
    drop(direct_refused);

    // AffineClient tries attaching partition 0 once, receives Overloaded,
    // succeeds over its ordinary connection, and does NOT re-ask ATTACH(0)
    // during the default 1s cooldown.
    assert_eq!(DEFAULT_ATTACH_BACKOFF, Duration::from_secs(1));
    assert_eq!(MAX_ATTACH_BACKOFF, Duration::from_secs(30));
    let mut affine = AffineClient::connect(proxy.addr()).unwrap();
    assert!(affine.is_affine());

    for _ in 0..8 {
        let r = affine.command("deposit", key0.clone(), "1").unwrap();
        assert!(matches!(r, Reply::Accepted { .. }), "{r:?}");
    }
    assert!(
        !affine.is_attached(0),
        "partition 0 must remain unattached while refused"
    );
    assert_eq!(
        proxy.attach_frames_for(0),
        1,
        "refused partition 0 must not be asked to ATTACH again immediately"
    );

    // Partition 1 still has a free slot and attaches normally despite partition 0
    // being backed off.
    let r1 = affine.command("deposit", key1.clone(), "3").unwrap();
    assert!(
        matches!(r1, Reply::Accepted { position, .. } if position.partition == 1),
        "{r1:?}"
    );
    assert!(affine.is_attached(1));
    assert_eq!(proxy.attach_frames_for(1), 1);

    // Lower the backoff window, release holder's slot on partition 0, wait out
    // the cooldown, and verify AffineClient retries and attaches cleanly.
    affine
        .set_attach_backoff(Duration::from_millis(60), Duration::from_millis(240))
        .unwrap();
    drop(holder);
    until("partition 0 place released", || {
        server.resident_stats()[0].attached == 0
    });
    thread::sleep(Duration::from_millis(260));

    let recovered = affine.command("deposit", key0.clone(), "4").unwrap();
    assert!(
        matches!(recovered, Reply::Accepted { position, .. } if position.partition == 0),
        "{recovered:?}"
    );
    assert!(
        affine.is_attached(0),
        "partition 0 should attach once cooldown expires and a place is free"
    );
    assert_eq!(proxy.attach_frames_for(0), 2);

    // Verify subsequent commands on partition 0 run directly with 0 hand-offs.
    let before = handle.path_counts(0);
    for _ in 0..5 {
        let r = affine.command("deposit", key0.clone(), "1").unwrap();
        assert!(matches!(r, Reply::Accepted { .. }), "{r:?}");
    }
    let after = handle.path_counts(0);
    assert_eq!(after.total_handoffs() - before.total_handoffs(), 0);

    drop(affine);
    drop(proxy);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_connection_made_again_attaches_before_it_sends_again() {
    let logs = [MemLog::new(), MemLog::new()];
    let live = LiveMulti::start(&logs, |c| {
        c.edges = 1;
        c.attach_to_partitions = true;
    });
    let handle1 = live.handle();
    let key0 = key_for(&handle1, 0);
    let sub_key0 = distinct_key_for(&handle1, 0, 500);
    assert_ne!(key0, sub_key0);

    let proxy = RecordingProxy::start(live.addr());

    // Part A: Direct Client with attach(0) + reconnect + subscription resume +
    // keyed command across a server restart.
    let mut client = Client::connect(proxy.addr()).unwrap();
    client.set_keepalive(Some(KEEPALIVE)).unwrap();
    client.set_pong_wait(Some(PONG_WAIT)).unwrap();
    client.set_reconnect(Some(PATIENCE)).unwrap();
    let att = client.attach(0).unwrap();
    assert!(att.is_ok(), "initial attach failed: {att:?}");
    assert_eq!(client.attached_partition(), Some(0));

    let (sub_id, sub_reply) = client.subscribe(sub_key0.clone()).unwrap();
    assert!(
        matches!(sub_reply, Reply::Subscribed { .. }),
        "{sub_reply:?}"
    );
    let pushed = |out: &Outbound, amount: u64| {
        let expected = format!("deposited {amount}");
        out.request == sub_id
            && matches!(&out.reply, Reply::Push { body, .. } if body.as_ref() == expected.as_bytes())
    };
    for amount in 1..=2 {
        live.deposit(&sub_key0, amount);
        let got = client.recv().unwrap();
        assert!(pushed(&got, amount), "{got:?}");
    }

    // Hold server replies and new connections while sending an idempotent
    // command, wait for Server 1 to apply it, then restart on the same logs.
    proxy.hold_new(true);
    proxy.set(Pass::Forward, Pass::Hold);
    let key0_clone = key0.clone();
    let call = thread::spawn(move || {
        let reply = client.command_idem("deposit", key0_clone, "5", IdemKey(42));
        (client, reply)
    });
    until("Server 1 applied keyed deposit", || {
        live.balance(&key0) == 5
    });

    proxy.cut();
    live.stop();

    let live2 = LiveMulti::start(&logs, |c| {
        c.edges = 1;
        c.attach_to_partitions = true;
    });
    // Publish a push while the client is disconnected.
    live2.deposit(&sub_key0, 3);
    proxy.point_at(live2.addr());
    proxy.set(Pass::Forward, Pass::Forward);
    proxy.hold_new(false);

    let (mut client, reply) = within(move || call.join().unwrap());
    let reply = reply.unwrap();
    assert!(
        matches!(&reply, Reply::Accepted { body, .. } if number(body) == 5),
        "expected idempotent Accepted(5), got {reply:?}"
    );
    assert_eq!(live2.balance(&key0), 5);
    assert_eq!(client.attached_partition(), Some(0));

    // Verify frame order on the reconnected socket carrying ATTACH(0):
    // HELLO -> ATTACH(0) strictly BEFORE any re-sent Message!
    let conns = proxy.snapshot();
    assert!(
        conns.len() >= 2,
        "expected initial + reconnected sockets: {conns:?}"
    );
    let reconn = conns
        .iter()
        .skip(1)
        .find(|frames| frames.contains(&SeenFrame::Attach(0)))
        .unwrap_or_else(|| {
            panic!("reconnected socket did not send ATTACH(0): {conns:?}");
        });
    assert!(
        reconn.len() >= 3,
        "reconnected socket must have HELLO, ATTACH, and re-sent requests: {reconn:?}"
    );
    assert_eq!(reconn[0], SeenFrame::Hello, "{reconn:?}");
    assert_eq!(reconn[1], SeenFrame::Attach(0), "{reconn:?}");
    assert!(
        matches!(reconn[2], SeenFrame::Message { .. }),
        "first message must follow ATTACH on reconnected socket: {reconn:?}"
    );

    // Subscription resumes cleanly at the exact push-2 mark with zero missed
    // and zero duplicated pushes.
    let resumed = client.recv().unwrap();
    assert_eq!(resumed.request, sub_id);
    match &resumed.reply {
        Reply::Subscribed { mark } => {
            assert_eq!(
                mark.place,
                Place::index(
                    Position {
                        partition: 0,
                        lsn: Lsn(2),
                    },
                    0,
                ),
                "resumed mark must match push 2: {resumed:?}"
            );
            assert!(mark.run.is_some(), "{resumed:?}");
        }
        other => panic!("expected resumed Subscribed, got {other:?}"),
    }
    let got3 = client.recv().unwrap();
    assert!(pushed(&got3, 3), "missed push 3: {got3:?}");
    live2.deposit(&sub_key0, 4);
    let got4 = client.recv().unwrap();
    assert!(pushed(&got4, 4), "live push 4: {got4:?}");
    assert_eq!(client.waiting(), 0);

    // Subsequent commands on the reconnected attached client cross 0 threads.
    let h2 = live2.handle();
    let warm = client.command("deposit", key0.clone(), "1").unwrap();
    assert!(matches!(warm, Reply::Accepted { .. }), "{warm:?}");
    let before = h2.path_counts(0);
    for _ in 0..5 {
        let r = client.command("deposit", key0.clone(), "1").unwrap();
        assert!(matches!(r, Reply::Accepted { .. }), "{r:?}");
    }
    let after = h2.path_counts(0);
    assert_eq!(after.total_handoffs() - before.total_handoffs(), 0);
    drop(client);
    drop(proxy);

    // Part B: AffineClient with reconnect attaches before re-sending after cut
    // and restart, and also falls back cleanly if the restarted server turns
    // attach_to_partitions off.
    let proxy2 = RecordingProxy::start(live2.addr());
    let mut affine = AffineClient::connect(proxy2.addr()).unwrap();
    affine.set_keepalive(Some(KEEPALIVE)).unwrap();
    affine.set_pong_wait(Some(PONG_WAIT)).unwrap();
    affine.set_reconnect(Some(PATIENCE)).unwrap();

    let r0 = affine.command("deposit", key0.clone(), "1").unwrap();
    assert!(matches!(r0, Reply::Accepted { .. }), "{r0:?}");
    assert!(affine.is_attached(0));
    assert_eq!(proxy2.accepted(), 2);

    proxy2.hold_new(true);
    proxy2.set(Pass::Forward, Pass::Hold);
    let key0_b = key0.clone();
    let expected_after = live2.balance(&key0) + 9;
    let call_b = thread::spawn(move || {
        let reply = affine.command_idem("deposit", key0_b, "9", IdemKey(99));
        (affine, reply)
    });
    until("Server 2 applied AffineClient keyed deposit", || {
        live2.balance(&key0) == expected_after
    });

    proxy2.cut();
    live2.stop();

    let live3 = LiveMulti::start(&logs, |c| {
        c.edges = 1;
        c.attach_to_partitions = true;
    });
    proxy2.point_at(live3.addr());
    proxy2.set(Pass::Forward, Pass::Forward);
    proxy2.hold_new(false);

    let (mut affine, reply_b) = within(move || call_b.join().unwrap());
    let reply_b = reply_b.unwrap();
    assert!(
        matches!(&reply_b, Reply::Accepted { body, .. } if number(body) == expected_after),
        "{reply_b:?}"
    );
    assert!(affine.is_attached(0));

    let conns2 = proxy2.snapshot();
    // Connection 2 is the reconnected partition-0 socket.
    let reconn_affine = conns2
        .iter()
        .skip(2)
        .find(|frames| frames.contains(&SeenFrame::Attach(0)))
        .expect("AffineClient reconnected socket must send ATTACH(0)");
    assert_eq!(reconn_affine[0], SeenFrame::Hello, "{reconn_affine:?}");
    assert_eq!(reconn_affine[1], SeenFrame::Attach(0), "{reconn_affine:?}");
    assert!(
        matches!(reconn_affine[2], SeenFrame::Message { .. }),
        "{reconn_affine:?}"
    );

    // Part C: Restart server with attach_to_partitions = false; a reconnected
    // attached Client falls back to ordinary without error.
    proxy2.cut();
    live3.stop();
    let live4 = LiveMulti::start(&logs, |c| {
        c.edges = 1;
        c.attach_to_partitions = false;
    });
    proxy2.point_at(live4.addr());
    let q = affine.query("balance", key0.clone(), "").unwrap();
    assert!(
        matches!(&q, Reply::Answer { body, .. } if number(body) == expected_after),
        "reconnected client must fall back cleanly when server disables CAP_AFFINE: {q:?}"
    );
    assert!(!affine.is_attached(0));

    drop(affine);
    drop(proxy2);
    live4.stop();
}

#[test]
fn a_connection_closed_for_idleness_is_made_again_at_its_next_use() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let key0 = key_for(&handle, 0);

    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
            // Short idle timeout (120 ms) so attached connections time out
            // deterministically while the client pauses between requests.
            c.wire.idle_timeout = 120_000_000;
        })
        .listen(Protocol::Native, local())
        .tell_routing(0)
        .start()
        .unwrap();
    let proxy = RecordingProxy::start(server.addr(Protocol::Native).unwrap());

    // Default AffineClient (reconnect is OFF): idle-closed attached connections
    // must be forgotten and lazily recreated and re-attached on next use.
    let mut affine = AffineClient::connect(proxy.addr()).unwrap();
    assert!(affine.is_affine());

    let r1 = affine.command("deposit", key0.clone(), "10").unwrap();
    assert!(
        matches!(&r1, Reply::Accepted { position, body } if position.partition == 0 && number(body) == 10),
        "{r1:?}"
    );
    assert!(affine.is_attached(0));
    assert_eq!(server.resident_stats()[0].attached, 1);
    assert_eq!(proxy.attach_frames_for(0), 1);

    // Wait until the server closes the idle attached connection and the proxy
    // has forwarded that specific attached connection's EOF to the client.
    until("attached connection closed for idleness", || {
        server.resident_stats()[0].attached == 0 && proxy.attached_conn_eof(0, 0)
    });

    // Next use (even a non-idempotent command!) transparently recreates and
    // re-attaches partition 0's connection without error or duplicate apply.
    let r2 = affine.command("deposit", key0.clone(), "7").unwrap();
    assert!(
        matches!(&r2, Reply::Accepted { position, body } if position.partition == 0 && number(body) == 17),
        "{r2:?}"
    );
    assert!(affine.is_attached(0));
    assert_eq!(server.resident_stats()[0].attached, 1);
    assert_eq!(proxy.attach_frames_for(0), 2);

    // Verify the recreated connection executes on partition 0 with 0 hand-offs.
    let before = handle.path_counts(0);
    for _ in 0..5 {
        let r = affine.command("deposit", key0.clone(), "1").unwrap();
        assert!(matches!(r, Reply::Accepted { .. }), "{r:?}");
    }
    let after = handle.path_counts(0);
    assert_eq!(after.total_handoffs() - before.total_handoffs(), 0);

    // Also verify keep_alive() forgets an idle-closed attached connection
    // cleanly without failing, and the next call re-attaches it.
    until("second idle close", || {
        server.resident_stats()[0].attached == 0 && proxy.attached_conn_eof(0, 1)
    });
    let _ = affine.keep_alive().unwrap();
    assert!(
        !affine.is_attached(0),
        "keep_alive must forget an idle-closed attached connection"
    );
    let q = affine.query("balance", key0.clone(), "").unwrap();
    assert!(
        matches!(&q, Reply::Answer { body, .. } if number(body) == 22),
        "{q:?}"
    );
    assert!(affine.is_attached(0));
    assert_eq!(proxy.attach_frames_for(0), 3);

    drop(affine);
    drop(proxy);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_request_over_the_attached_limits_and_a_blob_go_over_the_ordinary_connection() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .blobs(MemBlobStore::new())
        .start()
        .unwrap();
    let handle = runtime.handle();
    let key0 = key_for(&handle, 0);

    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .listen(Protocol::Native, local())
        .tell_routing(0)
        .start()
        .unwrap();
    let proxy = RecordingProxy::start(server.addr(Protocol::Native).unwrap());

    let mut affine = AffineClient::connect(proxy.addr()).unwrap();
    assert!(affine.is_affine());

    // Open and attach partition 0 with a small command.
    let small = affine.command("deposit", key0.clone(), "5").unwrap();
    assert!(matches!(small, Reply::Accepted { .. }), "{small:?}");
    assert!(affine.is_attached(0));
    assert_eq!(proxy.accepted(), 2);

    // 1. A request whose frame exceeds ATTACHED_MAX_FRAME (64 KiB) routes
    // transparently over the ordinary connection without error or disturbing
    // the attached connection.
    let large_payload = vec![b'm'; 70 * 1024];
    let large_reply = affine
        .command("memo", key0.clone(), large_payload.clone())
        .unwrap();
    assert!(
        matches!(large_reply, Reply::Accepted { .. }),
        "oversized memo must succeed over ordinary connection: {large_reply:?}"
    );

    // 2. Blobs (store_blob and load_blob) always go over the ordinary
    // connection.
    let blob_data = b"partition-affine client blob content".to_vec();
    let stored = affine.store_blob(&blob_data).unwrap();
    let Reply::BlobStored { blob } = stored else {
        panic!("expected BlobStored, got {stored:?}");
    };
    let loaded = affine.load_blob(&blob).unwrap();
    assert_eq!(
        loaded,
        Reply::Blob {
            blob,
            body: Bytes::from(blob_data),
        }
    );

    // 3. A mixed command_batch sends small commands over the attached
    // connection and oversized commands over the ordinary connection, returning
    // replies in exact caller order with exact per-key balances.
    let key0_a = distinct_key_for(&handle, 0, 1000);
    let key0_b = distinct_key_for(&handle, 0, 2000);
    let key0_c = distinct_key_for(&handle, 0, 3000);
    assert_ne!(key0_a, key0_b);
    assert_ne!(key0_b, key0_c);
    assert_ne!(key0_a, key0_c);
    let mixed = [
        BatchCmd::new("deposit", key0_a.as_str(), "11"),
        BatchCmd::new("memo", key0_b.as_str(), large_payload.as_slice()),
        BatchCmd::new("deposit", key0_c.as_str(), "29"),
    ];
    let mixed_replies = affine.command_batch(&mixed).unwrap();
    assert_eq!(mixed_replies.len(), 3);
    assert!(
        matches!(
            &mixed_replies[0],
            Reply::Accepted { position, body } if position.partition == 0 && number(body) == 11
        ),
        "mixed[0] reply out of order or wrong balance: {:?}",
        mixed_replies[0]
    );
    assert!(
        matches!(
            &mixed_replies[1],
            Reply::Accepted { position, body } if position.partition == 0 && number(body) == 1
        ),
        "mixed[1] oversized memo reply out of order or wrong balance: {:?}",
        mixed_replies[1]
    );
    assert!(
        matches!(
            &mixed_replies[2],
            Reply::Accepted { position, body } if position.partition == 0 && number(body) == 29
        ),
        "mixed[2] reply out of order or wrong balance: {:?}",
        mixed_replies[2]
    );

    // 4. Inspect recorded frames on the proxy:
    //    - Connection 0 is the ordinary connection (never sent ATTACH) and
    //      carried BOTH 70 KiB memos, STORE_BLOB, and LOAD_BLOB.
    //    - Connection 1 is the partition-0 attached connection and carried ONLY
    //      small frames (never a >64 KiB frame, never STORE_BLOB or LOAD_BLOB).
    let conns = proxy.snapshot();
    assert_eq!(conns.len(), 2);
    let ordinary = &conns[0];
    let attached = &conns[1];
    assert!(
        !ordinary.iter().any(|f| matches!(f, SeenFrame::Attach(_))),
        "ordinary connection must not send ATTACH: {ordinary:?}"
    );
    assert!(
        attached.contains(&SeenFrame::Attach(0)),
        "partition connection must have sent ATTACH(0): {attached:?}"
    );

    let ord_large_msgs = ordinary
        .iter()
        .filter(
            |f| matches!(f, SeenFrame::Message { payload_len, .. } if *payload_len == 70 * 1024),
        )
        .count();
    let ord_large_batches = ordinary
        .iter()
        .filter(|f| {
            matches!(
                f,
                SeenFrame::MessageBatch {
                    keys,
                    max_payload_len,
                } if keys.len() == 1 && keys[0] == key0_b && *max_payload_len == 70 * 1024
            )
        })
        .count();
    assert_eq!(
        ord_large_msgs, 1,
        "standalone 70 KiB command must travel over the ordinary connection: {ordinary:?}"
    );
    assert_eq!(
        ord_large_batches, 1,
        "oversized batch entry must travel over the ordinary connection: {ordinary:?}"
    );
    assert!(
        ordinary
            .iter()
            .any(|f| matches!(f, SeenFrame::StoreBlob { .. })),
        "STORE_BLOB must travel over the ordinary connection"
    );
    assert!(
        ordinary.contains(&SeenFrame::LoadBlob),
        "LOAD_BLOB must travel over the ordinary connection"
    );

    assert!(
        attached.iter().any(|f| matches!(
            f,
            SeenFrame::MessageBatch {
                keys,
                max_payload_len,
            } if keys.len() == 2
                && keys[0] == key0_a
                && keys[1] == key0_c
                && *max_payload_len <= frame::ATTACHED_MAX_FRAME
        )),
        "small commands in mixed batch must travel over the attached connection: {attached:?}"
    );
    assert!(
        !attached.iter().any(|f| match f {
            SeenFrame::StoreBlob { .. } | SeenFrame::LoadBlob => true,
            SeenFrame::Message { payload_len, .. } => *payload_len > frame::ATTACHED_MAX_FRAME,
            SeenFrame::MessageBatch {
                max_payload_len, ..
            } => *max_payload_len > frame::ATTACHED_MAX_FRAME,
            _ => false,
        }),
        "attached connection must never receive blobs or >64 KiB requests: {attached:?}"
    );

    // 5. The attached connection remains healthy and still runs with 0 hand-offs.
    let before = handle.path_counts(0);
    for _ in 0..5 {
        let r = affine.command("deposit", key0.clone(), "1").unwrap();
        assert!(matches!(r, Reply::Accepted { .. }), "{r:?}");
    }
    let after = handle.path_counts(0);
    assert_eq!(after.total_handoffs() - before.total_handoffs(), 0);

    // 6. On a direct attached Client, oversized frames, blobs, and a second
    // attach fail locally with InvalidInput without breaking the connection.
    let mut direct = Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
    let att = direct.attach(0).unwrap();
    assert!(att.is_ok());
    assert_eq!(direct.limits().max_frame, frame::ATTACHED_MAX_FRAME);
    assert_eq!(direct.limits().max_blob_frame, 0);

    let second_attach = direct.attach(0).unwrap_err();
    assert_eq!(second_attach.kind(), io::ErrorKind::InvalidInput);
    let too_big = direct
        .command("memo", key0.clone(), large_payload)
        .unwrap_err();
    assert_eq!(too_big.kind(), io::ErrorKind::InvalidInput);
    assert!(matches!(
        too_big
            .get_ref()
            .and_then(|e| e.downcast_ref::<ClientError>()),
        Some(ClientError::Request(_))
    ));
    let blob_store_err = direct.store_blob(b"nope").unwrap_err();
    assert_eq!(blob_store_err.kind(), io::ErrorKind::InvalidInput);
    let blob_load_err = direct
        .load_blob(&BlobRef {
            hash: [0u8; 32],
            len: 0,
        })
        .unwrap_err();
    assert_eq!(blob_load_err.kind(), io::ErrorKind::InvalidInput);
    let still_ok = direct.command("deposit", key0.clone(), "1").unwrap();
    assert!(matches!(still_ok, Reply::Accepted { .. }), "{still_ok:?}");

    // Attaching after a request has been sent also fails locally with
    // InvalidInput without breaking the connection.
    let mut after_req = Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
    let first = after_req.command("deposit", key0.clone(), "1").unwrap();
    assert!(matches!(first, Reply::Accepted { .. }), "{first:?}");
    let late_attach = after_req.attach(0).unwrap_err();
    assert_eq!(late_attach.kind(), io::ErrorKind::InvalidInput);
    let second = after_req.query("balance", key0.clone(), "").unwrap();
    assert!(matches!(second, Reply::Answer { .. }), "{second:?}");
    drop(after_req);

    drop(direct);
    drop(affine);
    drop(proxy);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn affine_pipeline_handles_mixed_overflow_and_reconnect_without_leaking_in_flight() {
    let logs = [MemLog::new(), MemLog::new()];
    let live1 = LiveMulti::start(&logs, |c| {
        c.edges = 1;
        c.attach_to_partitions = true;
    });
    let h1 = live1.handle();
    let key0 = key_for(&h1, 0);
    let key1 = key_for(&h1, 1);
    let key0_big = distinct_key_for(&h1, 0, 1000);
    assert_ne!(key0, key0_big);

    let proxy = RecordingProxy::start(live1.addr());
    let mut affine = AffineClient::connect(proxy.addr()).unwrap();
    affine.set_keepalive(Some(KEEPALIVE)).unwrap();
    affine.set_pong_wait(Some(PONG_WAIT)).unwrap();
    affine.set_reconnect(Some(PATIENCE)).unwrap();
    affine.set_autoflush(false);

    // Part 1: Mixed-partition AffinePipeline::send_batch with a >64 KiB memo
    // entry splits small commands across attached sockets and routes the
    // oversized memo over the ordinary connection, draining all replies cleanly.
    let large_payload = vec![b'p'; 70 * 1024];
    {
        let mut pipe = affine.pipeline(8);
        let mut batch = [
            Message::command(0, "deposit", key0.clone(), "4"),
            Message::command(0, "memo", key0_big.clone(), large_payload),
            Message::command(0, "deposit", key1.clone(), "6"),
        ];
        pipe.send_batch(&mut batch).unwrap();
        let expected_ids: BTreeSet<_> = batch.iter().map(|m| m.request).collect();
        assert_eq!(expected_ids.len(), 3, "batch request ids must be unique");
        assert_eq!(pipe.in_flight(), 3);

        let mut seen = BTreeSet::new();
        while pipe.in_flight() + pipe.waiting() > 0 {
            let out = pipe.recv().unwrap();
            assert!(expected_ids.contains(&out.request), "{out:?}");
            assert!(seen.insert(out.request), "duplicate reply {out:?}");
            assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");
        }
        assert_eq!(seen, expected_ids);
        assert_eq!(pipe.in_flight(), 0);
        assert_eq!(pipe.waiting(), 0);
    }
    assert!(affine.is_attached(0));
    assert!(affine.is_attached(1));
    assert_eq!(affine.misrouted(), 0);
    for st in live1.server.resident_stats() {
        assert_eq!(
            st.foreign, 0,
            "partition {} saw foreign forward",
            st.partition
        );
    }

    let snap1 = proxy.snapshot();
    assert!(
        snap1[0].iter().any(|f| match f {
            SeenFrame::Message { payload_len, .. } => *payload_len == 70 * 1024,
            SeenFrame::MessageBatch {
                max_payload_len, ..
            } => *max_payload_len == 70 * 1024,
            _ => false,
        }),
        "oversized pipeline entry must use ordinary connection: {:?}",
        snap1[0]
    );
    assert!(
        !snap1.iter().skip(1).flatten().any(|f| match f {
            SeenFrame::Message { payload_len, .. } => *payload_len > frame::ATTACHED_MAX_FRAME,
            SeenFrame::MessageBatch {
                max_payload_len, ..
            } => *max_payload_len > frame::ATTACHED_MAX_FRAME,
            _ => false,
        }),
        "attached connections must never carry >64 KiB pipeline entries"
    );

    // Part 2: Mid-pipeline connection cut + server restart across BOTH attached
    // partitions simultaneously! Exercises multi-connection redial in
    // `recv_wire` without 1 ms starvation and preserves exact `in_flight`
    // accounting across reconnect.
    let want0 = live1.balance(&key0) + 13;
    let want1 = live1.balance(&key1) + 17;
    proxy.hold_new(true);
    proxy.set(Pass::Forward, Pass::Hold);
    let key0_r = key0.clone();
    let key1_r = key1.clone();
    let drain = thread::spawn(move || {
        let mut replies = Vec::new();
        {
            let mut pipe = affine.pipeline(8);
            let mut batch = [
                Message::command(0, "deposit", key0_r, "13").with_idem(IdemKey(701)),
                Message::command(0, "deposit", key1_r, "17").with_idem(IdemKey(702)),
            ];
            pipe.send_batch(&mut batch).unwrap();
            while pipe.in_flight() + pipe.waiting() > 0 {
                replies.push(pipe.recv().unwrap());
            }
            assert_eq!(pipe.in_flight(), 0);
            assert_eq!(pipe.waiting(), 0);
        }
        (affine, replies)
    });

    until("Server 1 applied both pipelined deposits", || {
        live1.balance(&key0) == want0 && live1.balance(&key1) == want1
    });

    proxy.cut();
    live1.stop();

    let live2 = LiveMulti::start(&logs, |c| {
        c.edges = 1;
        c.attach_to_partitions = true;
    });
    proxy.point_at(live2.addr());
    proxy.set(Pass::Forward, Pass::Forward);
    proxy.hold_new(false);

    let (affine, replies) = within(move || drain.join().unwrap());
    assert_eq!(replies.len(), 2, "{replies:?}");
    let mut got_p0 = false;
    let mut got_p1 = false;
    for out in &replies {
        match &out.reply {
            Reply::Accepted { position, body } if position.partition == 0 => {
                assert_eq!(number(body), want0);
                got_p0 = true;
            }
            Reply::Accepted { position, body } if position.partition == 1 => {
                assert_eq!(number(body), want1);
                got_p1 = true;
            }
            other => panic!("unexpected pipelined reconnect reply: {other:?}"),
        }
    }
    assert!(got_p0 && got_p1, "missing partition reply: {replies:?}");
    assert!(affine.is_attached(0));
    assert!(affine.is_attached(1));
    assert_eq!(live2.balance(&key0), want0);
    assert_eq!(live2.balance(&key1), want1);

    drop(affine);
    drop(proxy);

    // Part 3: With reconnect OFF, closing ONE attached partition connection
    // mid-pipeline surfaces an error on `recv()` and prunes that dead
    // partition's `open` entries so draining the surviving partition finishes
    // with `in_flight() == 0` instead of hanging forever.
    let proxy3 = RecordingProxy::start(live2.addr());
    let mut plain = AffineClient::connect(proxy3.addr()).unwrap();
    plain.set_read_timeout(Some(PATIENCE)).unwrap();
    let _ = plain.command("deposit", key0.clone(), "1").unwrap();
    let _ = plain.command("deposit", key1.clone(), "1").unwrap();
    assert!(plain.is_attached(0));
    assert!(plain.is_attached(1));

    let want0_part3 = live2.balance(&key0) + 2;
    proxy3.set(Pass::Forward, Pass::Hold);
    {
        let mut pipe = plain.pipeline(8);
        let mut batch = [
            Message::command(0, "deposit", key0.clone(), "2"),
            Message::command(0, "deposit", key1.clone(), "3"),
        ];
        pipe.send_batch(&mut batch).unwrap();
        let req0 = batch[0].request;
        assert_eq!(pipe.in_flight(), 2);

        until("Server 2 applied partition 0 pipelined deposit", || {
            live2.balance(&key0) == want0_part3
        });

        // Drop only partition 1's attached proxy socket while replies are held,
        // then release partition 0's reply.
        proxy3.close_attached(1);
        until("partition 1 proxy socket closed", || {
            proxy3.attached_conn_eof(1, 0)
        });
        proxy3.set(Pass::Forward, Pass::Forward);

        let mut got_p0_reply = false;
        let mut errors = 0usize;
        while pipe.in_flight() + pipe.waiting() > 0 {
            match pipe.recv() {
                Ok(out) => {
                    assert_eq!(out.request, req0, "unexpected surviving reply: {out:?}");
                    assert!(
                        matches!(
                            &out.reply,
                            Reply::Accepted { position, body }
                                if position.partition == 0 && number(body) == want0_part3
                        ),
                        "{out:?}"
                    );
                    got_p0_reply = true;
                }
                Err(_) => {
                    errors += 1;
                }
            }
        }
        assert!(got_p0_reply, "surviving partition 0 reply was lost");
        assert_eq!(errors, 1, "expected exactly one disconnect error for p1");
        assert_eq!(pipe.in_flight(), 0);
        assert_eq!(pipe.waiting(), 0);
    }
    assert!(plain.is_attached(0));
    assert!(!plain.is_attached(1));

    // Next use lazily re-attaches partition 1 without error.
    let recovered = plain.command("deposit", key1.clone(), "5").unwrap();
    assert!(
        matches!(recovered, Reply::Accepted { position, .. } if position.partition == 1),
        "{recovered:?}"
    );
    assert!(plain.is_attached(1));

    drop(plain);
    drop(proxy3);
    live2.stop();
}

#[test]
fn an_affine_pipeline_that_only_sends_is_told_to_receive_first_once_its_queue_is_full() {
    let logs = [MemLog::new()];
    let live = LiveMulti::start(&logs, |c| c.edges = 1);
    let key = key_for(&live.handle(), 0);
    let mut affine = AffineClient::connect(live.addr()).unwrap();
    affine.set_keepalive(None).unwrap();
    affine.set_max_queued(4);
    let (affine, refused, most, sent) = within(move || {
        let mut affine = affine;
        let mut pipe = affine.pipeline(2);
        let mut refused = None;
        let mut most = 0;
        let mut sent = 0;
        for _ in 0..100 {
            match pipe.send(Message::command(0, "deposit", key.clone(), "1")) {
                Ok(_) => sent += 1,
                Err(error) => {
                    refused = Some(error);
                    break;
                }
            }
            most = most.max(pipe.waiting());
        }
        most = most.max(pipe.waiting());
        // Once what waits has been received, the pipeline sends again.
        while pipe.waiting() > 0 {
            pipe.recv().unwrap();
        }
        pipe.send(Message::command(0, "deposit", key.clone(), "1"))
            .unwrap();
        while pipe.in_flight() > 0 {
            pipe.recv().unwrap();
        }
        drop(pipe);
        (affine, refused, most, sent)
    });
    let refused = refused.expect("sending was refused once four replies waited");
    assert_eq!(refused.kind(), io::ErrorKind::WouldBlock, "{refused}");
    // The shared queue across the ordinary connection, any attached
    // connections, and the pipeline buffer never exceeds `max_queued` (4).
    assert!(most <= 4, "{most} replies waited, the most allowed is 4");
    assert!(
        sent < 100,
        "all {sent} commands were sent without a receive"
    );
    drop(affine);
    live.stop();
}

#[test]
fn pushes_read_while_an_affine_pipeline_waits_for_an_answer_stay_within_its_queue() {
    let logs = [MemLog::new()];
    let live = LiveMulti::start(&logs, |c| c.edges = 1);
    let handle = live.handle();
    let key = key_for(&handle, 0);
    let proxy = RecordingProxy::start(live.addr());
    let mut affine = AffineClient::connect(proxy.addr()).unwrap();
    affine.set_keepalive(None).unwrap();
    affine.set_max_queued(4);
    let (_sub, subscribed) = affine.subscribe(key.clone()).unwrap();
    assert!(
        matches!(subscribed, Reply::Subscribed { .. }),
        "{subscribed:?}"
    );
    // The answer the pipeline waits for never comes: what the client sends
    // from here on is held, while the pushes come through.
    proxy.set(Pass::Hold, Pass::Forward);
    for _ in 0..32 {
        let _ = handle.command(key.clone(), Command::Deposit(1)).wait();
    }
    let (affine, refused, waiting) = within(move || {
        let mut affine = affine;
        let mut pipe = affine.pipeline(1);
        pipe.send(Message::query(0, "balance", key.clone(), ""))
            .unwrap();
        let refused = pipe.send(Message::query(0, "balance", key, ""));
        let waiting = pipe.waiting();
        drop(pipe);
        (affine, refused, waiting)
    });
    let refused = refused.expect_err("the second send waited for room for ever");
    assert_eq!(refused.kind(), io::ErrorKind::WouldBlock, "{refused}");
    // Strict shared queue cap across all connections and the pipeline buffer.
    assert!(
        waiting <= 4,
        "{waiting} pushes waited, the most allowed is 4"
    );
    drop(affine);
    drop(proxy);
    live.stop();
}

#[cfg(feature = "tls")]
#[test]
fn tls_affine_client_attaches_and_routes_by_partition() {
    use zero_rs_client::rustls::RootCertStore;
    use zero_rs_client::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use zr_server::TlsSettings;

    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let srv_key = rcgen::KeyPair::generate().unwrap();
    let mut srv_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    srv_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();
    let tls = TlsSettings::new(
        vec![CertificateDer::from(srv_cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
    );
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();

    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .blobs(MemBlobStore::new())
        .start()
        .unwrap();
    let handle = runtime.handle();
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .listen(Protocol::Https, local())
        .tls(tls)
        .tell_routing(0)
        .start()
        .unwrap();

    let mut affine =
        AffineClient::connect_tls(server.addr(Protocol::Https).unwrap(), "localhost", roots)
            .unwrap();
    assert!(affine.is_affine());
    assert_eq!(affine.warm().unwrap(), 2);

    for p in 0..2u32 {
        let key = key_for(&handle, p);
        let warm = affine.command("deposit", key.clone(), "1").unwrap();
        assert!(matches!(warm, Reply::Accepted { .. }), "{warm:?}");
        let before = handle.path_counts(p);
        for _ in 0..5 {
            let r = affine.command("deposit", key.clone(), "1").unwrap();
            assert!(
                matches!(r, Reply::Accepted { position, .. } if position.partition == p),
                "{r:?}"
            );
        }
        let after = handle.path_counts(p);
        assert_eq!(after.total_handoffs() - before.total_handoffs(), 0);
        assert_eq!(after.total_wakeups() - before.total_wakeups(), 0);
    }

    let stored = affine.store_blob(b"tls-blob").unwrap();
    let Reply::BlobStored { blob } = stored else {
        panic!("expected BlobStored, got {stored:?}");
    };
    let loaded = affine.load_blob(&blob).unwrap();
    assert_eq!(
        loaded,
        Reply::Blob {
            blob,
            body: Bytes::from_static(b"tls-blob"),
        }
    );

    assert_eq!(affine.misrouted(), 0);
    for st in server.resident_stats() {
        assert_eq!(st.attached, 1);
        assert_eq!(st.foreign, 0);
    }

    drop(affine);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn command_batch_checks_room_up_front_and_stashes_completed_chunks_on_mid_batch_error() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .listen(Protocol::Native, local())
        .tell_routing(0)
        .start()
        .unwrap();
    let proxy = RecordingProxy::start(server.addr(Protocol::Native).unwrap());

    let mut affine = AffineClient::connect(proxy.addr()).unwrap();
    affine.set_read_timeout(Some(PATIENCE)).unwrap();
    assert!(affine.is_affine());
    assert_eq!(affine.warm().unwrap(), 2);

    let key0 = key_for(&handle, 0);
    let key1 = key_for(&handle, 1);
    let sub_key1 = distinct_key_for(&handle, 1, 500);

    // 1. Fill partition 1's attached connection inbox to `max_queued = 2` via
    //    subscription pushes read during a synchronous call on partition 1.
    affine.set_max_queued(2);
    let (sub_id, sub_reply) = affine.subscribe(sub_key1.clone()).unwrap();
    assert!(matches!(sub_reply, Reply::Subscribed { .. }));
    assert!(matches!(
        handle
            .command(sub_key1.as_str(), Command::Deposit(1))
            .wait(),
        Outcome::Accepted { .. }
    ));
    assert!(matches!(
        handle
            .command(sub_key1.as_str(), Command::Deposit(1))
            .wait(),
        Outcome::Accepted { .. }
    ));
    until("pushes arrive on partition 1 connection", || {
        // Trigger a query on partition 1 once pushes are on the wire so
        // `conn1.inbox` buffers the two pushes (`len == 2 == max_queued`).
        let _ = affine.query("balance", key1.clone(), "");
        affine.waiting() >= 2
    });

    // An unkeyed two-partition `command_batch` must fail with `WouldBlock`
    // BEFORE sending partition 0's chunk!
    let err = affine
        .command_batch(&[
            BatchCmd::new("deposit", key0.as_str(), "10"),
            BatchCmd::new("deposit", key1.as_str(), "20"),
        ])
        .expect_err("full queue on partition 1 must fail command_batch with WouldBlock");
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(
        affine
            .query("balance", key0.clone(), "")
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock,
        "shared queue budget must also block synchronous calls on sibling partitions"
    );
    match handle.query(key0.as_str(), Query::Balance).wait() {
        Outcome::Answer { answer, .. } => assert_eq!(
            answer.0, 0,
            "partition 0 chunk must not execute when partition 1 lacks queue room"
        ),
        other => panic!("expected Answer, got {other:?}"),
    }

    while affine.waiting() > 0 {
        let out = affine.recv().unwrap();
        assert_eq!(out.request, sub_id);
    }
    affine.unsubscribe(sub_id, sub_key1.clone()).unwrap();
    while affine.waiting() > 0 {
        let _ = affine.recv().unwrap();
    }

    let ok_unkeyed = affine
        .command_batch(&[
            BatchCmd::new("deposit", key0.as_str(), "10"),
            BatchCmd::new("deposit", key1.as_str(), "20"),
        ])
        .expect("retry after draining queue must succeed");
    assert_eq!(ok_unkeyed.len(), 2);
    match &ok_unkeyed[0] {
        Reply::Accepted { body, .. } => assert_eq!(number(body), 10),
        other => panic!("unexpected p0 reply: {other:?}"),
    }
    match &ok_unkeyed[1] {
        Reply::Accepted { body, .. } => assert_eq!(number(body), 20),
        other => panic!("unexpected p1 reply: {other:?}"),
    }

    // 2. Drop partition 1's attached connection so partition 0's chunk succeeds
    //    and partition 1's chunk fails mid-batch: partition 0's replies must be
    //    recoverable via `recv()` under their request IDs, and retrying the
    //    keyed batch must carry nothing out twice.
    affine.set_max_queued(64);
    proxy.close_attached(1);
    until("proxy closes partition 1 connection", || {
        proxy.attached_conn_eof(1, 0)
    });
    thread::sleep(Duration::from_millis(20));

    let mid_err = affine
        .command_batch(&[
            BatchCmd::new("deposit", key0.as_str(), "30").with_idem(IdemKey(183_001)),
            BatchCmd::new("deposit", key0.as_str(), "40").with_idem(IdemKey(183_002)),
            BatchCmd::new("deposit", key1.as_str(), "50").with_idem(IdemKey(183_003)),
        ])
        .expect_err("closed partition 1 connection must fail mid-batch");
    assert!(
        matches!(
            mid_err.kind(),
            io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
        ),
        "unexpected mid-batch error kind: {mid_err:?}"
    );

    assert_eq!(
        affine.waiting(),
        2,
        "completed partition 0 replies must remain stashed for recv()"
    );
    let r1 = affine.recv().unwrap();
    let r2 = affine.recv().unwrap();
    assert_eq!(r2.request, r1.request + 1);
    match r1.reply {
        Reply::Accepted { body, position } => {
            assert_eq!(position.partition, 0);
            assert_eq!(number(&body), 40);
        }
        other => panic!("expected first stashed p0 reply, got {other:?}"),
    }
    match r2.reply {
        Reply::Accepted { body, position } => {
            assert_eq!(position.partition, 0);
            assert_eq!(number(&body), 80);
        }
        other => panic!("expected second stashed p0 reply, got {other:?}"),
    }

    let retried = affine
        .command_batch(&[
            BatchCmd::new("deposit", key0.as_str(), "30").with_idem(IdemKey(183_001)),
            BatchCmd::new("deposit", key0.as_str(), "40").with_idem(IdemKey(183_002)),
            BatchCmd::new("deposit", key1.as_str(), "50").with_idem(IdemKey(183_003)),
        ])
        .expect("keyed retry must re-attach partition 1 and deduplicate partition 0");
    let nums: Vec<u64> = retried
        .iter()
        .map(|r| match r {
            Reply::Accepted { body, .. } => number(body),
            other => panic!("expected Accepted, got {other:?}"),
        })
        .collect();
    assert_eq!(nums, vec![40, 80, 70]);

    drop(affine);
    drop(proxy);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn affine_shared_max_queued_caps_total_across_multiple_partitions() {
    let logs = [MemLog::new(), MemLog::new()];
    let live = LiveMulti::start(&logs, |c| {
        c.edges = 1;
        c.attach_to_partitions = true;
    });
    let key0 = key_for(&live.handle(), 0);
    let key1 = key_for(&live.handle(), 1);
    let mut affine = AffineClient::connect(live.addr()).unwrap();
    affine.set_keepalive(None).unwrap();
    assert_eq!(affine.warm().unwrap(), 2);
    affine.set_max_queued(4);

    let (affine, refused, most, sent) = within(move || {
        let mut affine = affine;
        let mut pipe = affine.pipeline(8);
        let mut refused = None;
        let mut most = 0usize;
        let mut sent = 0usize;
        for i in 0..120 {
            let key = if i % 2 == 0 {
                key0.clone()
            } else {
                key1.clone()
            };
            match pipe.send(Message::query(0, "balance", key, "")) {
                Ok(_) => sent += 1,
                Err(error) => {
                    refused = Some(error);
                    break;
                }
            }
            most = most.max(pipe.waiting());
        }
        most = most.max(pipe.waiting());
        let mut received = 0usize;
        while pipe.in_flight() + pipe.waiting() > 0 {
            let out = pipe.recv().unwrap();
            assert!(matches!(out.reply, Reply::Answer { .. }), "{out:?}");
            received += 1;
            most = most.max(pipe.waiting());
        }
        assert_eq!(received, sent);
        drop(pipe);
        (affine, refused, most, sent)
    });
    let refused = refused.expect("sending must fail with WouldBlock once global queue hits 4");
    assert_eq!(refused.kind(), io::ErrorKind::WouldBlock, "{refused}");
    assert!(sent < 120, "all {sent} queries sent without receiving");
    assert!(
        most <= 4,
        "global waiting count {most} exceeded shared max_queued of 4"
    );
    drop(affine);
    live.stop();
}

#[test]
fn affine_shared_max_queued_bytes_caps_total_across_multiple_partitions() {
    let logs = [MemLog::new(), MemLog::new()];
    let live = LiveMulti::start(&logs, |c| {
        c.edges = 1;
        c.attach_to_partitions = true;
    });
    let key0 = key_for(&live.handle(), 0);
    let key1 = key_for(&live.handle(), 1);
    let mut affine = AffineClient::connect(live.addr()).unwrap();
    affine.set_keepalive(None).unwrap();
    assert_eq!(affine.warm().unwrap(), 2);

    // Each `balance` answer for an untouched account carries `b"0"` (1 byte)
    // plus 64 bytes of item overhead = 65 bytes. Setting the shared byte cap to
    // 195 (3 * 65) with a high item cap must halt decoding at 3 items total
    // across both attached partitions even with 8 replies pipelined.
    affine.set_max_queued(100);
    affine.set_max_queued_bytes(195);

    let (mut affine, refused, most, sent) = within(move || {
        let mut affine = affine;
        let mut pipe = affine.pipeline(8);
        let mut refused = None;
        let mut most = 0usize;
        let mut sent = 0usize;
        for i in 0..120 {
            let key = if i % 2 == 0 {
                key0.clone()
            } else {
                key1.clone()
            };
            match pipe.send(Message::query(0, "balance", key, "")) {
                Ok(_) => sent += 1,
                Err(error) => {
                    refused = Some(error);
                    break;
                }
            }
            most = most.max(pipe.waiting());
        }
        most = most.max(pipe.waiting());
        let mut received = 0usize;
        while pipe.in_flight() + pipe.waiting() > 0 {
            let out = pipe.recv().unwrap();
            assert!(matches!(out.reply, Reply::Answer { .. }), "{out:?}");
            received += 1;
            most = most.max(pipe.waiting());
        }
        assert_eq!(received, sent);
        drop(pipe);
        (affine, refused, most, sent)
    });
    let refused = refused.expect("sending must fail with WouldBlock once global byte cap hits 195");
    assert_eq!(refused.kind(), io::ErrorKind::WouldBlock, "{refused}");
    assert!(sent < 120, "all {sent} queries sent without receiving");
    assert!(
        most <= 3,
        "global waiting count {most} exceeded shared byte cap (3 x 65 = 195 bytes)"
    );

    // An oversized single reply (65 bytes > 10-byte cap) must still decode when
    // the global queue is empty so the client never deadlocks.
    affine.set_max_queued_bytes(10);
    let key0 = key_for(&live.handle(), 0);
    let reply = affine.query("balance", key0, "").unwrap();
    assert!(matches!(reply, Reply::Answer { .. }), "{reply:?}");

    drop(affine);
    live.stop();
}

#[test]
fn affine_alternating_round_trips_have_no_1ms_slice_penalty() {
    let logs = [MemLog::new(), MemLog::new()];
    let live = LiveMulti::start(&logs, |c| {
        c.edges = 1;
        c.attach_to_partitions = true;
    });
    let key0 = key_for(&live.handle(), 0);
    let key1 = key_for(&live.handle(), 1);
    let sub0 = distinct_key_for(&live.handle(), 0, 1000);
    let sub1 = distinct_key_for(&live.handle(), 1, 1000);

    let mut affine = AffineClient::connect(live.addr()).unwrap();
    affine.set_keepalive(None).unwrap();
    assert_eq!(affine.warm().unwrap(), 2);

    // Keep subscriptions active on both attached connections so every `recv()`
    // multiplexes across both sockets via `wait_readable_fds`.
    let (s0, r0) = affine.subscribe(sub0).unwrap();
    assert!(matches!(r0, Reply::Subscribed { .. }), "{r0:?}");
    let (s1, r1) = affine.subscribe(sub1).unwrap();
    assert!(matches!(r1, Reply::Subscribed { .. }), "{r1:?}");

    // Warm up caches and connection buffers.
    for _ in 0..10 {
        let _ = affine
            .send(Message::query(0, "balance", key0.clone(), ""))
            .unwrap();
        let _ = affine.recv().unwrap();
        let _ = affine
            .send(Message::query(0, "balance", key1.clone(), ""))
            .unwrap();
        let _ = affine.recv().unwrap();
    }

    let waits_before = affine.recv_poll_waits();
    let timeouts_before = affine.recv_poll_timeouts();
    let mut samples = Vec::with_capacity(120);
    for i in 0..120 {
        let key = if i % 2 == 0 {
            key0.clone()
        } else {
            key1.clone()
        };
        let t0 = Instant::now();
        let req = affine.send(Message::query(0, "balance", key, "")).unwrap();
        let got = affine.recv().unwrap();
        samples.push(t0.elapsed());
        assert_eq!(got.request, req);
        assert!(matches!(got.reply, Reply::Answer { .. }), "{got:?}");
    }
    samples.sort();
    let median = samples[samples.len() / 2];
    let total: Duration = samples.iter().copied().sum();
    let mean = total / u32::try_from(samples.len()).unwrap();
    let poll_waits = affine.recv_poll_waits() - waits_before;
    let poll_timeouts = affine.recv_poll_timeouts() - timeouts_before;
    assert_eq!(
        poll_timeouts, 0,
        "expected zero timed-out poll slices across 120 alternating round-trips, \
         got poll_timeouts={poll_timeouts}, poll_waits={poll_waits}, median={median:?}, mean={mean:?}"
    );
    assert!(
        poll_waits <= samples.len(),
        "expected at most 1 poll wait per alternating reply, \
         got poll_waits={poll_waits} for {} replies (median={median:?}, mean={mean:?})",
        samples.len()
    );

    let _ = (s0, s1);
    drop(affine);
    live.stop();
}

#[test]
#[ignore = "timed benchmark; run on a quiet host"]
fn timed_affine_alternating_round_trips_match_single_connection_latency() {
    let logs = [MemLog::new(), MemLog::new()];
    let live = LiveMulti::start(&logs, |c| {
        c.edges = 1;
        c.attach_to_partitions = true;
    });
    let key0 = key_for(&live.handle(), 0);
    let key1 = key_for(&live.handle(), 1);
    let sub0 = distinct_key_for(&live.handle(), 0, 1000);
    let sub1 = distinct_key_for(&live.handle(), 1, 1000);

    let mut affine = AffineClient::connect(live.addr()).unwrap();
    affine.set_keepalive(None).unwrap();
    assert_eq!(affine.warm().unwrap(), 2);

    let (s0, r0) = affine.subscribe(sub0).unwrap();
    assert!(matches!(r0, Reply::Subscribed { .. }), "{r0:?}");
    let (s1, r1) = affine.subscribe(sub1).unwrap();
    assert!(matches!(r1, Reply::Subscribed { .. }), "{r1:?}");

    for _ in 0..10 {
        let _ = affine
            .send(Message::query(0, "balance", key0.clone(), ""))
            .unwrap();
        let _ = affine.recv().unwrap();
        let _ = affine
            .send(Message::query(0, "balance", key1.clone(), ""))
            .unwrap();
        let _ = affine.recv().unwrap();
    }

    let mut single_samples = Vec::with_capacity(120);
    for _ in 0..120 {
        let t0 = Instant::now();
        let req = affine
            .send(Message::query(0, "balance", key0.clone(), ""))
            .unwrap();
        let got = affine.recv().unwrap();
        single_samples.push(t0.elapsed());
        assert_eq!(got.request, req);
        assert!(matches!(got.reply, Reply::Answer { .. }), "{got:?}");
    }
    single_samples.sort();
    let single_median = single_samples[single_samples.len() / 2];

    let mut alt_samples = Vec::with_capacity(120);
    for i in 0..120 {
        let key = if i % 2 == 0 {
            key0.clone()
        } else {
            key1.clone()
        };
        let t0 = Instant::now();
        let req = affine.send(Message::query(0, "balance", key, "")).unwrap();
        let got = affine.recv().unwrap();
        alt_samples.push(t0.elapsed());
        assert_eq!(got.request, req);
        assert!(matches!(got.reply, Reply::Answer { .. }), "{got:?}");
    }
    alt_samples.sort();
    let alt_median = alt_samples[alt_samples.len() / 2];
    assert!(
        alt_median < Duration::from_micros(500),
        "expected alternating median RTT < 500 us, got alt_median={alt_median:?}, single_median={single_median:?}"
    );
    assert!(
        alt_median <= single_median + Duration::from_micros(50),
        "expected alternating median within 50 us of single-partition median, \
         got alt_median={alt_median:?}, single_median={single_median:?}"
    );

    let _ = (s0, s1);
    drop(affine);
    live.stop();
}

#[test]
fn affine_idle_recv_times_out_and_wakes_immediately_on_second_partition_push() {
    let logs = [MemLog::new(), MemLog::new()];
    let live = LiveMulti::start(&logs, |c| {
        c.edges = 1;
        c.attach_to_partitions = true;
    });
    let key0 = key_for(&live.handle(), 0);
    let key1 = key_for(&live.handle(), 1);
    let mut affine = AffineClient::connect(live.addr()).unwrap();
    affine.set_keepalive(None).unwrap();
    assert_eq!(affine.warm().unwrap(), 2);

    let (_s0, r0) = affine.subscribe(key0).unwrap();
    assert!(matches!(r0, Reply::Subscribed { .. }), "{r0:?}");
    let (s1, r1) = affine.subscribe(key1.clone()).unwrap();
    assert!(matches!(r1, Reply::Subscribed { .. }), "{r1:?}");

    affine
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let idle_start = Instant::now();
    let err = affine.recv().unwrap_err();
    let idle_elapsed = idle_start.elapsed();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    assert!(
        idle_elapsed >= Duration::from_millis(120),
        "idle recv returned too early: {idle_elapsed:?}"
    );

    affine
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let handle = live.handle();
    let push_key = key1;
    let pusher = thread::spawn(move || {
        thread::sleep(Duration::from_millis(25));
        handle.command(push_key, Command::Deposit(1)).wait()
    });
    let wake_start = Instant::now();
    let pushed = affine.recv().unwrap();
    let wake_elapsed = wake_start.elapsed();
    let _ = pusher.join().unwrap();
    assert_eq!(pushed.request, s1);
    assert!(matches!(pushed.reply, Reply::Push { .. }), "{pushed:?}");
    assert!(
        wake_elapsed < Duration::from_secs(10),
        "push on second partition did not wake promptly: {wake_elapsed:?}"
    );

    drop(affine);
    live.stop();
}
