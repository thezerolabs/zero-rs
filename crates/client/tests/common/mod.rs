//! What the tests of the client against a live server share: the server
//! itself, on logs that outlive it, and a proxy between it and the client
//! that forwards, holds or drops what passes through it, or ends or cuts
//! the connection.

#![allow(dead_code)]

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use zero_rs_client::{Client, ClientError, FrameLimits, Kind, Message};
use zr_core::{Log, PartitionId, SnapshotStore, StoreError};
use zr_runtime::{Outcome, Runtime, RuntimeError, Storage};
use zr_server::{Protocol, Server, ServerConfig, TlsSettings};
use zr_testkit::ledger::{Command, Query};
use zr_testkit::{Ledger, MemLog};
use zr_wire::PREFACE;
use zr_wire::frame::{ClientFrame, Direction, FrameDecoder, OUTBOUND, OUTBOUND_BATCH};

/// Far longer than anything here takes when it works.
pub const PATIENCE: Duration = Duration::from_secs(20);

/// How often the proxy looks at what it has been told to do.
pub const TICK: Duration = Duration::from_millis(5);

/// The keepalive interval of the clients here, unless a test says
/// otherwise.
pub const KEEPALIVE: Duration = Duration::from_millis(100);

/// How long the clients here wait for the server once a ping has fallen
/// due, unless a test says otherwise.
pub const PONG_WAIT: Duration = Duration::from_millis(400);

/// The payload of a request large enough that a few of them are more than
/// the sockets between the client and the proxy hold: a client that sends
/// them to a proxy that reads nothing is held up.
pub const BIG: usize = 512 * 1024;

/// What the proxy does with the bytes going one way on a connection.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Pass {
    /// Passes them on.
    Forward,
    /// Keeps them, and passes them on once told to forward again.
    Hold,
    /// Throws them away.
    Drop,
    /// Reads none of them, so that they wait in the sockets, and the
    /// sender is held up once those are full.
    Stall,
}

/// What the proxy has been told, and what it has seen.
struct Shared {
    upstream: Mutex<SocketAddr>,
    /// Whether what passes is read as frames of the protocol, which it is
    /// not under TLS.
    frames: bool,
    to_server: Mutex<Pass>,
    to_client: Mutex<Pass>,
    /// While set, a new connection is taken but not passed on.
    hold_new: AtomicBool,
    /// Every connection made so far: set once it has been cut.
    cut: Mutex<Vec<Arc<AtomicBool>>>,
    /// Every connection made so far: set once the server's side of it is
    /// to end.
    ended: Mutex<Vec<Arc<AtomicBool>>>,
    /// How many connections have had their end passed on to the client.
    ends: AtomicUsize,
    accepted: AtomicUsize,
    /// Every frame the clients sent, as the proxy read them.
    seen: Mutex<Vec<ClientFrame>>,
    /// How many replies and pushes the server has sent, alone or in
    /// batches, as the proxy read them.
    replies: AtomicUsize,
    stop: AtomicBool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A proxy between the clients and a server, on a local port.
pub struct Proxy {
    addr: SocketAddr,
    shared: Arc<Shared>,
}

impl Proxy {
    /// A proxy that reads what passes as frames of the protocol, so that it
    /// can count them.
    pub fn start(upstream: SocketAddr) -> Proxy {
        Proxy::with(upstream, true)
    }

    /// A proxy that passes bytes on without reading them, as it must under
    /// TLS. It counts nothing.
    pub fn opaque(upstream: SocketAddr) -> Proxy {
        Proxy::with(upstream, false)
    }

    fn with(upstream: SocketAddr, frames: bool) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a local port");
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::new(Shared {
            upstream: Mutex::new(upstream),
            frames,
            to_server: Mutex::new(Pass::Forward),
            to_client: Mutex::new(Pass::Forward),
            hold_new: AtomicBool::new(false),
            cut: Mutex::new(Vec::new()),
            ended: Mutex::new(Vec::new()),
            ends: AtomicUsize::new(0),
            accepted: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
            replies: AtomicUsize::new(0),
            stop: AtomicBool::new(false),
        });
        let accepting = Arc::clone(&shared);
        thread::spawn(move || {
            while !accepting.stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client, _)) => {
                        accepting.accepted.fetch_add(1, Ordering::SeqCst);
                        let shared = Arc::clone(&accepting);
                        thread::spawn(move || link(client, shared));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(TICK),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => panic!("the proxy's listener: {error}"),
                }
            }
        });
        Proxy { addr, shared }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Says what to do from now on with what goes each way on the
    /// connections that have not been cut.
    pub fn set(&self, to_server: Pass, to_client: Pass) {
        *lock(&self.shared.to_server) = to_server;
        *lock(&self.shared.to_client) = to_client;
    }

    /// Every connection made so far goes silent for good, both ways, and
    /// is never closed by the proxy: the network has gone away.
    pub fn cut(&self) {
        for cut in lock(&self.shared.cut).iter() {
            cut.store(true, Ordering::SeqCst);
        }
    }

    /// The server's side of every connection made so far ends, as a server
    /// ends it: what the proxy holds for the client is passed on, then the
    /// end of the connection. From then on nothing the client sends on it
    /// is read.
    pub fn end(&self) {
        for ended in lock(&self.shared.ended).iter() {
            ended.store(true, Ordering::SeqCst);
        }
    }

    /// How many connections have had their end passed on to the client.
    pub fn ends(&self) -> usize {
        self.shared.ends.load(Ordering::SeqCst)
    }

    /// How many replies and pushes the server has sent through the proxy,
    /// whether or not the proxy passed them on.
    pub fn replies(&self) -> usize {
        self.shared.replies.load(Ordering::SeqCst)
    }

    /// Takes new connections from now on without passing them on, until
    /// told otherwise.
    pub fn hold_new(&self, hold: bool) {
        self.shared.hold_new.store(hold, Ordering::SeqCst);
    }

    /// Passes new connections on to `upstream` from now on.
    pub fn point_at(&self, upstream: SocketAddr) {
        *lock(&self.shared.upstream) = upstream;
    }

    /// How many connections the proxy has taken.
    pub fn accepted(&self) -> usize {
        self.shared.accepted.load(Ordering::SeqCst)
    }

    /// How many commands for `key` the clients have sent, on every
    /// connection.
    pub fn commands(&self, key: &str) -> usize {
        let is = |message: &Message| message.kind == Kind::Command && message.key == key;
        lock(&self.shared.seen)
            .iter()
            .map(|frame| match frame {
                ClientFrame::Message(message) => usize::from(is(message)),
                ClientFrame::MessageBatch { messages, .. } => {
                    messages.iter().filter(|message| is(message)).count()
                }
                _ => 0,
            })
            .sum()
    }

    /// How many pings the clients have sent to show that they are there,
    /// with an empty body, unlike a hello.
    pub fn pings(&self) -> usize {
        lock(&self.shared.seen)
            .iter()
            .filter(|frame| matches!(frame, ClientFrame::Ping(body) if body.is_empty()))
            .count()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
    }
}

/// One connection through the proxy: waits while new connections are
/// held, connects to the server and moves bytes both ways.
fn link(client: TcpStream, shared: Arc<Shared>) {
    while shared.hold_new.load(Ordering::SeqCst) {
        if shared.stop.load(Ordering::SeqCst) {
            return;
        }
        thread::sleep(TICK);
    }
    let upstream = *lock(&shared.upstream);
    // A server that is not there closes the client's connection, as a
    // server that has gone would.
    let Ok(server) = TcpStream::connect(upstream) else {
        return;
    };
    let cut = Arc::new(AtomicBool::new(false));
    lock(&shared.cut).push(Arc::clone(&cut));
    let ended = Arc::new(AtomicBool::new(false));
    lock(&shared.ended).push(Arc::clone(&ended));
    let link = Link { cut, ended };
    let (client_in, server_out) = (client.try_clone().unwrap(), server.try_clone().unwrap());
    let up = {
        let (shared, link) = (Arc::clone(&shared), link.clone());
        thread::spawn(move || pump(client_in, server_out, &shared, &link, true))
    };
    pump(server, client, &shared, &link, false);
    let _ = up.join();
}

/// What the proxy was told about one connection.
#[derive(Clone)]
struct Link {
    cut: Arc<AtomicBool>,
    ended: Arc<AtomicBool>,
}

/// Moves bytes one way until either end is gone, as the proxy has been
/// told to. Unless the proxy is opaque, what goes to the server is read as
/// frames on the way, and so is what comes back, to count the replies.
fn pump(mut from: TcpStream, mut to: TcpStream, shared: &Shared, link: &Link, up: bool) {
    from.set_read_timeout(Some(TICK)).unwrap();
    let mut requests = FrameDecoder::new(Direction::ToServer, FrameLimits::default());
    let mut replies = FrameDecoder::new(Direction::ToClient, FrameLimits::default());
    let mut preface = PREFACE.len();
    let mut held = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let pass = || {
        if link.cut.load(Ordering::SeqCst) {
            Pass::Drop
        } else if up {
            *lock(&shared.to_server)
        } else {
            *lock(&shared.to_client)
        }
    };
    while !shared.stop.load(Ordering::SeqCst) {
        if link.ended.load(Ordering::SeqCst) {
            if !up {
                let _ = to.write_all(&held);
                let _ = to.shutdown(Shutdown::Write);
                shared.ends.fetch_add(1, Ordering::SeqCst);
            }
            // Nothing more is read either way: what the client sends from
            // now on waits in the sockets.
            while !shared.stop.load(Ordering::SeqCst) {
                thread::sleep(TICK);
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
        if now == Pass::Stall {
            thread::sleep(TICK);
            continue;
        }
        let n = match from.read(&mut buf) {
            Ok(n) => n,
            Err(error)
                if matches!(
                    error.kind(),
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
            // A connection that has been cut says nothing, not even that
            // it has ended.
            if !link.cut.load(Ordering::SeqCst) {
                let _ = to.shutdown(Shutdown::Write);
            }
            return;
        }
        if shared.frames && up {
            let mut input = &buf[..n];
            let skip = preface.min(input.len());
            input = &input[skip..];
            preface -= skip;
            while let Some(frame) = requests
                .decode(&mut input)
                .expect("a well-formed frame from the client")
            {
                let frame = ClientFrame::parse(frame).expect("a frame that decodes");
                lock(&shared.seen).push(frame);
            }
        } else if shared.frames {
            let mut input = &buf[..n];
            while let Ok(Some(frame)) = replies.decode(&mut input) {
                // A batch says first how many it holds.
                let count = match (frame.kind, &frame.body[..]) {
                    (OUTBOUND_BATCH, [low, high, ..]) => {
                        usize::from(u16::from_le_bytes([*low, *high]))
                    }
                    (OUTBOUND, _) => 1,
                    _ => 0,
                };
                shared.replies.fetch_add(count, Ordering::SeqCst);
            }
        }
        match pass() {
            Pass::Forward if held.is_empty() => {
                if to.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
            Pass::Forward | Pass::Hold | Pass::Stall => held.extend_from_slice(&buf[..n]),
            Pass::Drop => {}
        }
    }
}

/// Storage in memory that outlives a runtime, so that a runtime started
/// again on it finds what the one before wrote, as after a restart.
struct Kept {
    logs: Vec<MemLog>,
}

impl Storage for Kept {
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

    /// Nothing to guard: its logs are this storage's own memory, which no
    /// other runtime opens.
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

/// A server, and the runtime behind it, of one partition on kept logs.
pub struct Live {
    runtime: Runtime<Ledger>,
    server: Server,
    protocol: Protocol,
}

impl Live {
    /// A server of the native protocol over plain TCP.
    pub fn start(logs: &[MemLog]) -> Live {
        Live::start_with(logs, |_| {})
    }

    /// A server of the native protocol over plain TCP, whose settings
    /// `configure` changes.
    pub fn start_with(logs: &[MemLog], configure: impl FnOnce(&mut ServerConfig)) -> Live {
        Live::serving(logs, None, configure)
    }

    /// A server of the native protocol on a local port: over TLS, with
    /// these settings, if there are any, and otherwise over plain TCP.
    pub fn serving(
        logs: &[MemLog],
        tls: Option<TlsSettings>,
        configure: impl FnOnce(&mut ServerConfig),
    ) -> Live {
        let runtime = Runtime::builder(Ledger)
            .partitions(1)
            .storage(Kept {
                logs: logs.to_vec(),
            })
            .start()
            .unwrap();
        let protocol = match tls {
            Some(_) => Protocol::Https,
            None => Protocol::Native,
        };
        let mut builder = Server::builder(&runtime)
            .listen(protocol, "127.0.0.1:0".parse().unwrap())
            .configure(configure);
        if let Some(tls) = tls {
            builder = builder.tls(tls);
        }
        let server = builder.start().unwrap();
        Live {
            runtime,
            server,
            protocol,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.server.addr(self.protocol).unwrap()
    }

    pub fn balance(&self, account: &str) -> u64 {
        match self
            .runtime
            .handle()
            .query(account.to_owned(), Query::Balance)
            .wait()
        {
            Outcome::Answer { answer, .. } => answer.0,
            other => panic!("expected the balance, got {other:?}"),
        }
    }

    pub fn deposit(&self, account: &str, amount: u64) {
        match self
            .runtime
            .handle()
            .command(account.to_owned(), Command::Deposit(amount))
            .wait()
        {
            Outcome::Accepted { .. } => {}
            other => panic!("expected the deposit to be accepted, got {other:?}"),
        }
    }

    pub fn stop(self) {
        self.server.shutdown();
        self.runtime.shutdown();
    }
}

pub fn logs() -> Vec<MemLog> {
    vec![MemLog::new()]
}

/// A client through the proxy, with the keepalive interval and the wait
/// for the server of the tests here.
pub fn client(proxy: &Proxy) -> Client {
    let mut client = Client::connect(proxy.addr()).expect("connecting through the proxy");
    client.set_keepalive(Some(KEEPALIVE)).unwrap();
    client.set_pong_wait(Some(PONG_WAIT)).unwrap();
    client
}

/// Runs `call` on a thread of its own and returns what it returns. A call
/// that does not return within [`PATIENCE`] fails the test.
pub fn within<T: Send + 'static>(call: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, result) = mpsc::channel();
    thread::spawn(move || {
        let _ = done.send(call());
    });
    result
        .recv_timeout(PATIENCE)
        .expect("the call returned in time")
}

/// Waits until `check` holds.
pub fn until(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !check() {
        assert!(Instant::now() < deadline, "waited in vain until {what}");
        thread::sleep(TICK);
    }
}

/// Waits until the proxy has passed the end of `n` connections on to the
/// client.
pub fn until_ended(proxy: &Proxy, n: usize) {
    until("the end of the connection has been passed on", || {
        proxy.ends() >= n
    });
}

/// The protocol's own error inside an `io::Error`, if it carries one.
pub fn wire(error: &io::Error) -> Option<&ClientError> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ClientError>())
}

pub fn number(body: &[u8]) -> u64 {
    std::str::from_utf8(body).unwrap().parse().unwrap()
}
