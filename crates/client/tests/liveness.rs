//! The client when the network fails it: against a live server, through a
//! proxy in the test that forwards, holds or drops what passes through it,
//! one way or both. A proxy that drops everything is a network that has
//! gone away without a word, which a closed socket is not.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use zero_rs_client::{
    BatchCmd, Client, ClientConfig, ClientError, FrameLimits, IdemKey, Kind, Message, Outbound,
    Position, Reply,
};
use zr_core::{Log, PartitionId, SnapshotStore, StoreError};
use zr_runtime::{Outcome, Runtime, RuntimeError, Storage};
use zr_server::{Protocol, Server, ServerConfig};
use zr_testkit::ledger::{Command, Query};
use zr_testkit::{Ledger, MemLog};
use zr_wire::PREFACE;
use zr_wire::frame::{ClientFrame, Direction, Frame, FrameDecoder, OUTBOUND, OUTBOUND_BATCH};

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

/// How often the proxy looks at what it has been told to do.
const TICK: Duration = Duration::from_millis(5);

/// The keepalive interval of the clients here, unless a test says
/// otherwise.
const KEEPALIVE: Duration = Duration::from_millis(100);

/// How long the clients here wait for the server once a ping has fallen
/// due, unless a test says otherwise.
const PONG_WAIT: Duration = Duration::from_millis(400);

/// What the proxy does with the bytes going one way on a connection.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Pass {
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
    /// On connections made from now on, how many messages are passed on to
    /// the server before the proxy reads no more of what the client sends.
    allowance: Mutex<Option<usize>>,
    /// While set, connections made from now on keep every reply and push
    /// the server sends until they end, and pass on everything else.
    hold_replies: AtomicBool,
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
struct Proxy {
    addr: SocketAddr,
    shared: Arc<Shared>,
}

impl Proxy {
    fn start(upstream: SocketAddr) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a local port");
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::new(Shared {
            upstream: Mutex::new(upstream),
            to_server: Mutex::new(Pass::Forward),
            to_client: Mutex::new(Pass::Forward),
            hold_new: AtomicBool::new(false),
            cut: Mutex::new(Vec::new()),
            ended: Mutex::new(Vec::new()),
            ends: AtomicUsize::new(0),
            allowance: Mutex::new(None),
            hold_replies: AtomicBool::new(false),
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

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Says what to do from now on with what goes each way on the
    /// connections that have not been cut.
    fn set(&self, to_server: Pass, to_client: Pass) {
        *lock(&self.shared.to_server) = to_server;
        *lock(&self.shared.to_client) = to_client;
    }

    /// Every connection made so far goes silent for good, both ways, and
    /// is never closed by the proxy: the network has gone away.
    fn cut(&self) {
        for cut in lock(&self.shared.cut).iter() {
            cut.store(true, Ordering::SeqCst);
        }
    }

    /// The server's side of every connection made so far ends, as a server
    /// ends it: what the proxy holds for the client is passed on, then the
    /// end of the connection. From then on nothing the client sends on it
    /// is read.
    fn end(&self) {
        for ended in lock(&self.shared.ended).iter() {
            ended.store(true, Ordering::SeqCst);
        }
    }

    /// How many connections have had their end passed on to the client.
    fn ends(&self) -> usize {
        self.shared.ends.load(Ordering::SeqCst)
    }

    /// On connections made from now on, passes at most `messages` messages
    /// on to the server and then reads no more from the client, as a
    /// server that has stopped reading. `None` passes on everything.
    fn allow(&self, messages: Option<usize>) {
        *lock(&self.shared.allowance) = messages;
    }

    /// While set, connections made from now on keep every reply and push
    /// the server sends until they end, and pass on everything else, such
    /// as the server's hello.
    fn hold_replies(&self, hold: bool) {
        self.shared.hold_replies.store(hold, Ordering::SeqCst);
    }

    /// How many replies and pushes the server has sent through the proxy,
    /// whether or not the proxy passed them on.
    fn replies(&self) -> usize {
        self.shared.replies.load(Ordering::SeqCst)
    }

    /// Takes new connections from now on without passing them on, until
    /// told otherwise.
    fn hold_new(&self, hold: bool) {
        self.shared.hold_new.store(hold, Ordering::SeqCst);
    }

    /// Passes new connections on to `upstream` from now on.
    fn point_at(&self, upstream: SocketAddr) {
        *lock(&self.shared.upstream) = upstream;
    }

    /// How many connections the proxy has taken.
    fn accepted(&self) -> usize {
        self.shared.accepted.load(Ordering::SeqCst)
    }

    /// How many commands for `key` the clients have sent, on every
    /// connection.
    fn commands(&self, key: &str) -> usize {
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
    fn pings(&self) -> usize {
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
    let link = Link {
        cut,
        ended,
        allowance: *lock(&shared.allowance),
        hold_replies: shared.hold_replies.load(Ordering::SeqCst),
    };
    let (client_in, server_out) = (client.try_clone().unwrap(), server.try_clone().unwrap());
    let up = {
        let (shared, link) = (Arc::clone(&shared), link.clone());
        thread::spawn(move || pump(client_in, server_out, &shared, link, true))
    };
    pump(server, client, &shared, link, false);
    let _ = up.join();
}

/// What the proxy was told about one connection.
#[derive(Clone)]
struct Link {
    cut: Arc<AtomicBool>,
    ended: Arc<AtomicBool>,
    /// How many messages to pass on to the server, if not all.
    allowance: Option<usize>,
    /// Whether the replies and pushes are kept until the connection ends.
    hold_replies: bool,
}

/// A frame as it goes on the wire.
fn encoded(frame: &Frame) -> Vec<u8> {
    let mut bytes = (frame.body.len() as u32 + 1).to_le_bytes().to_vec();
    bytes.push(frame.kind);
    bytes.extend_from_slice(&frame.body);
    bytes
}

/// Moves bytes one way until either end is gone, as the proxy has been
/// told to. What goes to the server is read as frames on the way, and so
/// is what comes back, to count the replies.
fn pump(mut from: TcpStream, mut to: TcpStream, shared: &Shared, mut link: Link, up: bool) {
    from.set_read_timeout(Some(TICK)).unwrap();
    // The proxy reads batches as large as the largest a test here sends.
    let limits = FrameLimits {
        max_batch_frame: LARGE_BATCH,
        ..FrameLimits::default()
    };
    let mut decoder = FrameDecoder::new(Direction::ToServer, limits);
    let mut replies = FrameDecoder::new(Direction::ToClient, limits);
    let mut preface = PREFACE.len();
    let mut held = Vec::new();
    // The replies and pushes kept until the connection ends.
    let mut kept = Vec::new();
    let mut stalled = false;
    let mut buf = vec![0u8; 64 * 1024];
    let cut = Arc::clone(&link.cut);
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
        if link.ended.load(Ordering::SeqCst) {
            if !up {
                held.extend_from_slice(&kept);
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
        if now == Pass::Stall || stalled {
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
            if !cut.load(Ordering::SeqCst) {
                let _ = to.shutdown(Shutdown::Write);
            }
            return;
        }
        // How much of what was read is passed on.
        let mut n = n;
        if up {
            let mut input = &buf[..n];
            let skip = preface.min(input.len());
            input = &input[skip..];
            preface -= skip;
            while let Some(frame) = decoder
                .decode(&mut input)
                .expect("a well-formed frame from the client")
            {
                let frame = ClientFrame::parse(frame).expect("a frame that decodes");
                let message = matches!(
                    frame,
                    ClientFrame::Message(_) | ClientFrame::MessageBatch { .. }
                );
                lock(&shared.seen).push(frame);
                if let (true, Some(left)) = (message, link.allowance.as_mut()) {
                    *left = left.saturating_sub(1);
                    if *left == 0 {
                        // The rest of what was read is never passed on.
                        n -= input.len();
                        stalled = true;
                        break;
                    }
                }
            }
        } else {
            let mut input = &buf[..n];
            let mut others = Vec::new();
            while let Ok(Some(frame)) = replies.decode(&mut input) {
                let reply = frame.kind == OUTBOUND || frame.kind == OUTBOUND_BATCH;
                // A batch says first how many it holds.
                let count = match (frame.kind, &frame.body[..]) {
                    (OUTBOUND_BATCH, [low, high, ..]) => {
                        usize::from(u16::from_le_bytes([*low, *high]))
                    }
                    _ => usize::from(reply),
                };
                shared.replies.fetch_add(count, Ordering::SeqCst);
                if link.hold_replies {
                    let bytes = encoded(&frame);
                    match reply {
                        true => kept.extend_from_slice(&bytes),
                        false => others.extend_from_slice(&bytes),
                    }
                }
            }
            if link.hold_replies {
                if to.write_all(&others).is_err() {
                    return;
                }
                continue;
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
struct Live {
    runtime: Runtime<Ledger>,
    server: Server,
}

impl Live {
    fn start(logs: &[MemLog]) -> Live {
        Live::start_with(logs, |_| {})
    }

    /// A server whose settings `configure` changes.
    fn start_with(logs: &[MemLog], configure: impl FnOnce(&mut ServerConfig)) -> Live {
        let runtime = Runtime::builder(Ledger)
            .partitions(1)
            .storage(Kept {
                logs: logs.to_vec(),
            })
            .start()
            .unwrap();
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, "127.0.0.1:0".parse().unwrap())
            .configure(configure)
            .start()
            .unwrap();
        Live { runtime, server }
    }

    fn addr(&self) -> SocketAddr {
        self.server.addr(Protocol::Native).unwrap()
    }

    fn balance(&self, account: &str) -> u64 {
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

    fn deposit(&self, account: &str, amount: u64) -> Position {
        match self
            .runtime
            .handle()
            .command(account.to_owned(), Command::Deposit(amount))
            .wait()
        {
            Outcome::Accepted { position, .. } => position,
            other => panic!("expected the deposit to be accepted, got {other:?}"),
        }
    }

    fn stop(self) {
        self.server.shutdown();
        self.runtime.shutdown();
    }
}

fn logs() -> Vec<MemLog> {
    vec![MemLog::new()]
}

/// A client through the proxy, with the keepalive interval and the wait
/// for the server of the tests here.
fn client(proxy: &Proxy) -> Client {
    let mut client = Client::connect(proxy.addr()).expect("connecting through the proxy");
    client.set_keepalive(Some(KEEPALIVE)).unwrap();
    client.set_pong_wait(Some(PONG_WAIT)).unwrap();
    client
}

/// Runs `call` on a thread of its own and returns what it returns. A call
/// that does not return within [`PATIENCE`] fails the test: a call that
/// hangs is what the tests here are about.
fn within<T: Send + 'static>(call: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, result) = mpsc::channel();
    thread::spawn(move || {
        let _ = done.send(call());
    });
    result
        .recv_timeout(PATIENCE)
        .expect("the call returned in time")
}

/// Waits until `check` holds.
fn until(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !check() {
        assert!(Instant::now() < deadline, "waited in vain until {what}");
        thread::sleep(TICK);
    }
}

/// The protocol's own error inside an `io::Error`, if it carries one.
fn wire(error: &io::Error) -> Option<&ClientError> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ClientError>())
}

fn number(body: &[u8]) -> u64 {
    std::str::from_utf8(body).unwrap().parse().unwrap()
}

#[test]
fn behind_a_proxy_that_drops_everything_a_waiting_call_fails_in_time_with_an_unknown_outcome() {
    let live = Live::start(&logs());
    let proxy = Proxy::start(live.addr());
    let mut client = client(&proxy);
    // The connection works.
    let reply = client.query("balance", "alice", "").unwrap();
    assert!(matches!(reply, Reply::Answer { .. }), "{reply:?}");

    proxy.set(Pass::Drop, Pass::Drop);
    let started = Instant::now();
    let (mut client, error) = within(move || {
        let error = client.command("deposit", "alice", "5").unwrap_err();
        (client, error)
    });
    let took = started.elapsed();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{error}");
    assert!(
        matches!(
            wire(&error),
            Some(ClientError::OutcomeUnknown { request: None, .. })
        ),
        "{error}"
    );
    // A ping fell due when the call had sent nothing for the keepalive
    // interval, and nothing came for the wait after it.
    assert!(took >= KEEPALIVE + PONG_WAIT, "{took:?}");
    assert!(
        took < KEEPALIVE + PONG_WAIT + Duration::from_secs(10),
        "{took:?}"
    );

    // The connection is over, and the client does not connect again
    // unless told to.
    let again = client.recv().unwrap_err();
    assert!(
        matches!(wire(&again), Some(ClientError::OutcomeUnknown { .. })),
        "{again}"
    );
    assert!(client.query("balance", "alice", "").is_err());
    assert_eq!(proxy.accepted(), 1);
    drop(client);
    live.stop();
}

#[test]
fn a_server_that_holds_its_answers_for_less_than_the_wait_is_not_taken_for_gone() {
    let live = Live::start(&logs());
    let proxy = Proxy::start(live.addr());
    let mut client = client(&proxy);
    client
        .set_pong_wait(Some(Duration::from_millis(1_500)))
        .unwrap();
    // Everything the server sends is held, the answers to pings as well,
    // for a while.
    proxy.set(Pass::Forward, Pass::Hold);
    let call = thread::spawn(move || {
        let reply = client.command("deposit", "alice", "5");
        (client, reply)
    });
    until("the server has carried out the command", || {
        live.balance("alice") == 5
    });
    thread::sleep(Duration::from_millis(500));
    proxy.set(Pass::Forward, Pass::Forward);
    let (mut client, reply) = within(move || call.join().unwrap());
    let reply = reply.unwrap();
    assert!(matches!(reply, Reply::Accepted { .. }), "{reply:?}");
    // The pings went on while it waited.
    assert!(proxy.pings() >= 2, "{} pings", proxy.pings());
    let reply = client.query("balance", "alice", "").unwrap();
    assert!(matches!(&reply, Reply::Answer { body, .. } if number(body) == 5));
    drop(client);
    live.stop();
}

#[test]
fn a_call_on_a_connection_that_has_been_quiet_finds_out_in_the_wait_that_the_server_is_gone() {
    // An interval far longer than the wait: a call that only pinged once
    // it had waited the interval would take that long to find out.
    let keepalive = Duration::from_secs(8);
    let live = Live::start(&logs());
    let proxy = Proxy::start(live.addr());
    let mut client = client(&proxy);
    client.set_keepalive(Some(keepalive)).unwrap();
    client.query("balance", "alice", "").unwrap();
    thread::sleep(keepalive + Duration::from_millis(100));

    proxy.set(Pass::Drop, Pass::Drop);
    let started = Instant::now();
    let error = within(move || client.query("balance", "alice", "").unwrap_err());
    let took = started.elapsed();
    assert!(
        matches!(
            wire(&error),
            Some(ClientError::OutcomeUnknown { request: None, .. })
        ),
        "{error}"
    );
    assert!(took >= PONG_WAIT, "{took:?}");
    assert!(took < keepalive, "{took:?}");
    live.stop();
}

#[test]
fn a_client_told_to_keep_alive_pings_an_idle_connection_and_finds_out_when_it_has_gone() {
    let live = Live::start(&logs());
    let proxy = Proxy::start(live.addr());
    let mut client = client(&proxy);

    // Before the interval has passed there is nothing to do. The interval
    // is far longer here than a slow machine takes from connecting to the
    // call.
    client.set_keepalive(Some(PATIENCE)).unwrap();
    assert!(!client.keep_alive().unwrap());
    assert_eq!(proxy.pings(), 0);

    // Once it has passed with nothing sent, the call pings, and returns
    // without waiting for the answer, which the proxy holds back: a call
    // that waited for it would fail once the wait for the server had
    // passed, which is far longer here than a slow machine takes to pass
    // the answer on afterwards.
    client.set_keepalive(Some(KEEPALIVE)).unwrap();
    client.set_pong_wait(Some(PATIENCE)).unwrap();
    thread::sleep(KEEPALIVE + Duration::from_millis(50));
    proxy.set(Pass::Forward, Pass::Hold);
    assert!(client.keep_alive().unwrap());
    until("the ping has gone out", || proxy.pings() == 1);
    proxy.set(Pass::Forward, Pass::Forward);
    // The client hears from the server, so that no ping is due.
    client.ping().unwrap();
    client.set_pong_wait(Some(PONG_WAIT)).unwrap();

    // Once the network has gone, keeping alive finds out without ever
    // waiting for the server: the call that pings into the silence returns
    // at once, and a later one finds out once the wait for the server after
    // that ping has passed in full.
    proxy.set(Pass::Drop, Pass::Drop);
    let deadline = Instant::now() + PATIENCE;
    let mut pinged = None;
    let error = loop {
        let called = Instant::now();
        match client.keep_alive() {
            Ok(true) => {
                pinged.get_or_insert(called);
            }
            Ok(false) => {}
            Err(error) => break error,
        }
        assert!(Instant::now() < deadline, "the silence was never noticed");
        thread::sleep(TICK);
    };
    // Only a ping sent since the client last heard the server can have
    // fallen due.
    let pinged = pinged.expect("a call pinged into the silence and returned");
    assert!(pinged.elapsed() >= PONG_WAIT, "{:?}", pinged.elapsed());
    assert!(
        matches!(
            wire(&error),
            Some(ClientError::OutcomeUnknown { request: None, .. })
        ),
        "{error}"
    );
    live.stop();
}

/// A server on kept logs behind a proxy, and a client through the proxy
/// that connects again when it has lost its connection.
fn restartable() -> (Vec<MemLog>, Live, Proxy, Client) {
    let logs = logs();
    let live = Live::start(&logs);
    let proxy = Proxy::start(live.addr());
    let mut client = client(&proxy);
    client.set_reconnect(Some(PATIENCE)).unwrap();
    (logs, live, proxy, client)
}

/// Cuts every connection the proxy has made, stops the server and starts it
/// again on the same logs, and lets new connections through to it.
fn restart(logs: &[MemLog], live: Live, proxy: &Proxy) -> Live {
    proxy.cut();
    live.stop();
    let live = Live::start(logs);
    proxy.point_at(live.addr());
    proxy.set(Pass::Forward, Pass::Forward);
    proxy.hold_new(false);
    live
}

#[test]
fn with_reconnect_a_command_with_an_idempotency_key_is_carried_out_once_across_a_restart_and_answered()
 {
    let (logs, live, proxy, mut client) = restartable();
    // The answer is held, and a new connection waits until the server is
    // back.
    proxy.hold_new(true);
    proxy.set(Pass::Forward, Pass::Hold);
    let call = thread::spawn(move || {
        let reply = client.command_idem("deposit", "alice", "5", IdemKey(7));
        (client, reply)
    });
    until("the server has carried out the command", || {
        live.balance("alice") == 5
    });
    let live = restart(&logs, live, &proxy);

    let (mut client, reply) = within(move || call.join().unwrap());
    let reply = reply.unwrap();
    assert!(
        matches!(&reply, Reply::Accepted { body, .. } if number(body) == 5),
        "{reply:?}"
    );
    assert_eq!(live.balance("alice"), 5);
    // Sent on each connection, carried out once.
    assert_eq!(proxy.commands("alice"), 2);
    assert_eq!(proxy.accepted(), 2);
    let reply = client.query("balance", "alice", "").unwrap();
    assert!(matches!(&reply, Reply::Answer { body, .. } if number(body) == 5));
    drop(client);
    live.stop();
}

#[test]
fn with_reconnect_a_command_without_a_key_is_sent_once_and_its_outcome_is_unknown() {
    let (logs, live, proxy, mut client) = restartable();
    proxy.hold_new(true);
    proxy.set(Pass::Forward, Pass::Hold);
    let call = thread::spawn(move || {
        let reply = client.command("deposit", "bob", "3");
        let request = client.last_request();
        (client, request, reply)
    });
    until("the server has carried out the command", || {
        live.balance("bob") == 3
    });
    let live = restart(&logs, live, &proxy);

    let (mut client, request, reply) = within(move || call.join().unwrap());
    let error = reply.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{error}");
    assert!(
        matches!(
            wire(&error),
            Some(ClientError::OutcomeUnknown { request: Some(lost), .. }) if *lost == request
        ),
        "{error}"
    );
    assert_eq!(proxy.commands("bob"), 1);
    assert_eq!(live.balance("bob"), 3);
    // The client goes on, on its new connection.
    let reply = client.query("balance", "bob", "").unwrap();
    assert!(matches!(&reply, Reply::Answer { body, .. } if number(body) == 3));
    assert_eq!(proxy.accepted(), 2);
    drop(client);
    live.stop();
}

#[test]
fn with_reconnect_requests_in_flight_are_sent_again_or_reported_each_on_its_own() {
    let (logs, live, proxy, mut client) = restartable();
    proxy.hold_new(true);
    proxy.set(Pass::Forward, Pass::Hold);
    let keyed = client
        .send(Message::command(0, "deposit", "carol", "2").with_idem(IdemKey(9)))
        .unwrap();
    let bare = client
        .send(Message::command(0, "deposit", "dave", "4"))
        .unwrap();
    let query = client
        .send(Message::query(0, "balance", "erin", ""))
        .unwrap();
    until("the server has carried out the commands", || {
        live.balance("carol") == 2 && live.balance("dave") == 4
    });
    let live = restart(&logs, live, &proxy);

    let (_client, mut got) = within(move || {
        let got: Vec<io::Result<Outbound>> = (0..3).map(|_| client.recv()).collect();
        (client, got)
    });
    // The one that may not be sent again is reported first, as it is known
    // first; the others are answered by the server.
    let lost = got.remove(0).unwrap_err();
    assert!(
        matches!(
            wire(&lost),
            Some(ClientError::OutcomeUnknown { request: Some(r), .. }) if *r == bare
        ),
        "{lost}"
    );
    let mut answered: Vec<Outbound> = got.into_iter().map(Result::unwrap).collect();
    answered.sort_by_key(|outbound| outbound.request);
    assert_eq!(answered.len(), 2);
    assert_eq!(answered[0].request, keyed);
    assert!(matches!(&answered[0].reply, Reply::Accepted { body, .. } if number(body) == 2));
    assert_eq!(answered[1].request, query);
    assert!(matches!(&answered[1].reply, Reply::Answer { body, .. } if number(body) == 0));
    assert_eq!(proxy.commands("carol"), 2);
    assert_eq!(proxy.commands("dave"), 1);
    assert_eq!(live.balance("carol"), 2);
    live.stop();
}

#[test]
fn with_reconnect_a_pipeline_reports_the_request_it_may_not_send_again_and_counts_it_answered() {
    let (logs, live, proxy, mut client) = restartable();
    proxy.hold_new(true);
    proxy.set(Pass::Forward, Pass::Hold);
    let call = thread::spawn(move || {
        let mut pipeline = client.pipeline(4);
        let bare = pipeline
            .send(Message::command(0, "deposit", "hal", "1"))
            .unwrap();
        let keyed = pipeline
            .send(Message::command(0, "deposit", "hal", "2").with_idem(IdemKey(11)))
            .unwrap();
        let got = [pipeline.recv(), pipeline.recv()];
        let left = pipeline.in_flight();
        drop(pipeline);
        (client, bare, keyed, got, left)
    });
    until("the server has carried out the commands", || {
        live.balance("hal") == 3
    });
    let live = restart(&logs, live, &proxy);

    let (_client, bare, keyed, [first, second], left) = within(move || call.join().unwrap());
    let lost = first.unwrap_err();
    assert!(
        matches!(
            wire(&lost),
            Some(ClientError::OutcomeUnknown { request: Some(r), .. }) if *r == bare
        ),
        "{lost}"
    );
    let second = second.unwrap();
    assert_eq!(second.request, keyed);
    assert!(matches!(&second.reply, Reply::Accepted { body, .. } if number(body) == 3));
    assert_eq!(left, 0);
    assert_eq!(live.balance("hal"), 3);
    live.stop();
}

#[test]
fn with_reconnect_a_batch_reports_the_command_it_may_not_send_again_and_keeps_the_others() {
    let (logs, live, proxy, mut client) = restartable();
    proxy.hold_new(true);
    proxy.set(Pass::Forward, Pass::Hold);
    let call = thread::spawn(move || {
        let commands = [
            BatchCmd::new("deposit", "ivy", "1"),
            BatchCmd::new("deposit", "ivy", "2").with_idem(IdemKey(12)),
        ];
        let replies = client.command_batch(&commands);
        (client, replies)
    });
    until("the server has carried out the commands", || {
        live.balance("ivy") == 3
    });
    let live = restart(&logs, live, &proxy);

    let (mut client, replies) = within(move || call.join().unwrap());
    // The first request of the connection is the first of the batch.
    let error = replies.unwrap_err();
    assert!(
        matches!(
            wire(&error),
            Some(ClientError::OutcomeUnknown {
                request: Some(1),
                ..
            })
        ),
        "{error}"
    );
    let other = client.recv().unwrap();
    assert_eq!(other.request, 2);
    assert!(matches!(&other.reply, Reply::Accepted { body, .. } if number(body) == 3));
    assert_eq!(client.waiting(), 0);
    // The batch went on the first connection, the command that may be sent
    // again on the second as well.
    assert_eq!(proxy.commands("ivy"), 3);
    assert_eq!(live.balance("ivy"), 3);
    drop(client);
    live.stop();
}

#[test]
fn with_reconnect_a_server_that_does_not_come_back_fails_the_call_once_the_time_given_has_passed() {
    let window = Duration::from_secs(1);
    let (_logs, live, proxy, mut client) = restartable();
    client.set_reconnect(Some(window)).unwrap();
    // The network goes, and a new connection is taken but never answered.
    proxy.hold_new(true);
    proxy.cut();
    let started = Instant::now();
    let (mut client, error) = within(move || {
        let error = client.query("balance", "jo", "").unwrap_err();
        (client, error)
    });
    let took = started.elapsed();
    assert!(
        matches!(
            wire(&error),
            Some(ClientError::OutcomeUnknown { request: None, .. })
        ),
        "{error}"
    );
    // The silence is found out first, then the client tries for the time
    // it was given.
    assert!(took >= KEEPALIVE + PONG_WAIT + window, "{took:?}");
    assert!(
        took < KEEPALIVE + PONG_WAIT + window + Duration::from_secs(10),
        "{took:?}"
    );
    assert!(proxy.accepted() >= 2);
    // The client has given up, and says so at once.
    let started = Instant::now();
    let again = client.query("balance", "jo", "").unwrap_err();
    assert!(
        matches!(
            wire(&again),
            Some(ClientError::OutcomeUnknown { request: None, .. })
        ),
        "{again}"
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    live.stop();
}

#[test]
fn connecting_again_is_turned_on_before_the_first_request_or_not_at_all() {
    let live = Live::start(&logs());
    let mut client = Client::connect(live.addr()).unwrap();
    for refused in [
        client.set_reconnect(Some(Duration::ZERO)).unwrap_err(),
        client.set_pong_wait(Some(Duration::ZERO)).unwrap_err(),
    ] {
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");
    }
    client.set_pong_wait(None).unwrap();
    client.query("balance", "kim", "").unwrap();
    let refused = client.set_reconnect(Some(PATIENCE)).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");
    // Turning it off is always allowed, and the client goes on as it was.
    client.set_reconnect(None).unwrap();
    client.query("balance", "kim", "").unwrap();
    drop(client);
    live.stop();
}

#[test]
fn with_reconnect_a_subscription_resumes_after_the_last_push_it_had() {
    let (logs, live, proxy, mut client) = restartable();
    let (sub, reply) = client.subscribe("frank").unwrap();
    assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");
    let pushed = |pushed: &Outbound, amount: u64| {
        let said = format!("deposited {amount}");
        pushed.request == sub
            && matches!(&pushed.reply, Reply::Push { body, .. } if body.as_ref() == said.as_bytes())
    };
    for amount in 1..=2 {
        live.deposit("frank", amount);
        let got = client.recv().unwrap();
        assert!(pushed(&got, amount), "{got:?}");
    }

    // Published while the client is away, and after it is back.
    proxy.hold_new(true);
    proxy.cut();
    live.stop();
    let live = Live::start(&logs);
    live.deposit("frank", 3);
    proxy.point_at(live.addr());
    proxy.hold_new(false);

    let (mut client, resumed) = within(move || {
        let resumed = client.recv();
        (client, resumed)
    });
    let resumed = resumed.unwrap();
    match resumed.reply {
        Reply::Subscribed { mark } => {
            assert_eq!(
                mark.place,
                zero_rs_client::Place::index(
                    zero_rs_client::Position {
                        partition: 0,
                        lsn: zero_rs_client::Lsn(2),
                    },
                    0,
                ),
                "{resumed:?}"
            );
            assert!(mark.run.is_some(), "{resumed:?}");
        }
        other => panic!("expected Subscribed, got {other:?}"),
    }
    let first = client.recv();
    live.deposit("frank", 4);
    let second = client.recv();
    for (amount, got) in [(3, first), (4, second)] {
        let got = got.unwrap();
        assert!(pushed(&got, amount), "{got:?}");
    }
    assert_eq!(client.waiting(), 0);
    drop(client);
    live.stop();
}

/// The payload of a request large enough that a few of them are more than
/// the sockets between the client and the proxy hold: a client that sends
/// them to a proxy that reads nothing is held up.
const BIG: usize = 512 * 1024;

/// Waits until the proxy has passed the end of `n` connections on to the
/// client.
fn until_ended(proxy: &Proxy, n: usize) {
    until("the end of the connection has been passed on", || {
        proxy.ends() >= n
    });
}

/// Checks that every request in `sent` was answered once, in `got`, by the
/// server: none of them was lost.
fn answered_once(sent: &[u64], got: &[io::Result<Outbound>]) {
    let mut answered: Vec<u64> = got
        .iter()
        .map(|got| match got {
            Ok(outbound) => {
                assert!(
                    matches!(outbound.reply, Reply::Answer { .. }),
                    "{outbound:?}"
                );
                outbound.request
            }
            Err(error) => panic!("{error}"),
        })
        .collect();
    answered.sort_unstable();
    let mut sent = sent.to_vec();
    sent.sort_unstable();
    assert_eq!(answered, sent);
}

/// The largest batch frame of the test below, on both sides: room for more
/// than the sockets between the client and the proxy hold.
const LARGE_BATCH: usize = (16 << 20) + 64;

/// The large commands of the test below: 14 MiB in all.
const LARGE_COMMANDS: u64 = 28;

#[test]
fn with_reconnect_a_reply_read_while_a_resend_is_held_up_still_reaches_the_call_waiting_for_it() {
    let logs = logs();
    let live = Live::start_with(&logs, |config| config.wire.max_batch_frame = LARGE_BATCH);
    let proxy = Proxy::start(live.addr());
    let config = ClientConfig {
        limits: FrameLimits {
            max_batch_frame: LARGE_BATCH,
            ..FrameLimits::default()
        },
        ..ClientConfig::default()
    };
    let stream = TcpStream::connect(proxy.addr()).unwrap();
    let mut client = Client::from_stream(stream, config).unwrap();
    client.set_keepalive(None).unwrap();
    client.set_reconnect(Some(PATIENCE)).unwrap();
    // What the server answers on the first connection never arrives.
    proxy.set(Pass::Forward, Pass::Drop);
    let big = "x".repeat(BIG);
    let call = thread::spawn(move || {
        let mut commands = vec![BatchCmd::new("deposit", "max", "1").with_idem(IdemKey(31))];
        for n in 0..LARGE_COMMANDS {
            commands
                .push(BatchCmd::new("deposit", "max", &big).with_idem(IdemKey(32 + u128::from(n))));
        }
        let replies = client.command_batch(&commands);
        (client, replies)
    });
    let all = 1 + LARGE_COMMANDS as usize;
    until("the server has answered every command", || {
        proxy.replies() >= all
    });
    assert_eq!(live.balance("max"), 1);
    // The next connection passes on the first command sent again and then
    // reads no more, so that the client is held up sending the rest, more
    // than the sockets hold; the answer to it comes with the end of that
    // connection.
    proxy.allow(Some(1));
    proxy.hold_replies(true);
    proxy.set(Pass::Forward, Pass::Forward);
    proxy.end();
    until_ended(&proxy, 1);
    until("the server has answered the command sent again", || {
        proxy.replies() > all
    });
    proxy.allow(None);
    proxy.hold_replies(false);
    proxy.end();
    until_ended(&proxy, 2);

    let (_client, replies) = within(move || call.join().unwrap());
    let replies = replies.unwrap();
    assert_eq!(replies.len(), all);
    assert!(
        matches!(&replies[0], Reply::Accepted { body, .. } if number(body) == 1),
        "{:?}",
        replies[0]
    );
    // The others are not deposits the ledger can read.
    for reply in &replies[1..] {
        assert!(matches!(reply, Reply::Refused(_)), "{reply:?}");
    }
    assert_eq!(live.balance("max"), 1);
    assert_eq!(proxy.accepted(), 3);
    live.stop();
}

#[test]
fn with_reconnect_a_pipeline_counts_the_replies_read_before_a_write_failed() {
    let (_logs, live, proxy, mut client) = restartable();
    client.set_keepalive(None).unwrap();
    let (go, gate) = mpsc::channel::<()>();
    let big = "x".repeat(BIG);
    let call = thread::spawn(move || {
        let mut pipeline = client.pipeline(64);
        let mut sent = vec![
            pipeline
                .send(Message::query(0, "balance", "lee", ""))
                .unwrap(),
        ];
        gate.recv().unwrap();
        for _ in 0..16 {
            let query = Message::query(0, "balance", "lee", big.clone());
            sent.push(pipeline.send(query).unwrap());
        }
        let got: Vec<io::Result<Outbound>> = sent.iter().map(|_| pipeline.recv()).collect();
        let left = pipeline.in_flight();
        drop(pipeline);
        (client, sent, got, left)
    });
    // The answer to the first query is in the client's socket, then the
    // end of the connection, and the client finds both when it is held up
    // sending the rest.
    until("the server has answered the first query", || {
        proxy.replies() >= 1
    });
    proxy.end();
    until_ended(&proxy, 1);
    go.send(()).unwrap();

    let (_client, sent, got, left) = within(move || call.join().unwrap());
    answered_once(&sent, &got);
    assert_eq!(left, 0);
    assert_eq!(proxy.accepted(), 2);
    live.stop();
}

#[test]
fn with_reconnect_replies_read_before_a_write_failed_are_received_in_the_order_they_came() {
    let (_logs, live, proxy, mut client) = restartable();
    client.set_keepalive(None).unwrap();
    client
        .set_write_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    // The answer to the first query is held, and the proxy then reads no
    // more of what the client sends.
    proxy.set(Pass::Forward, Pass::Hold);
    let first = client
        .send(Message::query(0, "balance", "lee", ""))
        .unwrap();
    until("the server has answered the first query", || {
        proxy.replies() >= 1
    });
    proxy.set(Pass::Stall, Pass::Hold);
    let (stalled, held_up) = mpsc::channel::<()>();
    let (go, gate) = mpsc::channel::<()>();
    let big = "x".repeat(BIG);
    let call = thread::spawn(move || {
        let mut sent = vec![first];
        // Sending goes on until the output has no room and the write
        // timeout passes: the rest is still queued.
        loop {
            assert!(sent.len() < 64, "sending was never held up");
            match client.send(Message::query(0, "balance", "lee", big.clone())) {
                Ok(request) => sent.push(request),
                Err(error) if error.kind() == io::ErrorKind::TimedOut => break,
                Err(error) => panic!("{error}"),
            }
        }
        stalled.send(()).unwrap();
        gate.recv().unwrap();
        let got: Vec<io::Result<Outbound>> = sent.iter().map(|_| client.recv()).collect();
        (client, sent, got)
    });
    held_up.recv_timeout(PATIENCE).unwrap();
    // The answer comes with the end of the connection, while the client
    // is waiting to send the rest.
    proxy.end();
    until_ended(&proxy, 1);
    proxy.set(Pass::Forward, Pass::Forward);
    go.send(()).unwrap();

    let (_client, sent, got) = within(move || call.join().unwrap());
    let came_first = got[0].as_ref().map(|outbound| outbound.request);
    assert_eq!(came_first.ok(), Some(first), "{:?}", got[0]);
    answered_once(&sent, &got);
    assert_eq!(proxy.accepted(), 2);
    live.stop();
}

#[test]
fn with_reconnect_a_caller_that_only_sends_across_losses_is_told_to_receive_first() {
    let (_logs, live, proxy, mut client) = restartable();
    client.set_keepalive(None).unwrap();
    client.set_max_queued(4);
    // Deposits the ledger refuses, should one ever reach it.
    let big = "9".repeat(BIG);
    let (client, proxy, refused) = within(move || {
        for round in 0..8 {
            // The connection ends, and nothing more sent on it is read. The
            // client finds out once it is held up sending, and the commands
            // in flight on it may not be sent again.
            proxy.end();
            until_ended(&proxy, round + 1);
            let mut sent = 0;
            while proxy.accepted() <= round + 1 {
                assert!(sent < 64, "the end of the connection was never found");
                let command = Message::command(0, "deposit", "nia", big.clone());
                if let Err(error) = client.send(command) {
                    return (client, proxy, Some(error));
                }
                sent += 1;
            }
        }
        (client, proxy, None)
    });
    let refused = refused.expect("sending was refused once enough waited to be received");
    assert_eq!(refused.kind(), io::ErrorKind::WouldBlock, "{refused}");
    let mut client = client;
    let waiting = client.waiting();
    assert!(waiting >= 4, "{waiting}");
    // Sending stays refused, and costs nothing, until they are received.
    let again = client
        .send(Message::command(0, "deposit", "nia", "9".repeat(BIG)))
        .unwrap_err();
    assert_eq!(again.kind(), io::ErrorKind::WouldBlock, "{again}");
    assert_eq!(client.waiting(), waiting);
    for _ in 0..waiting {
        let lost = client.recv().unwrap_err();
        assert!(
            matches!(
                wire(&lost),
                Some(ClientError::OutcomeUnknown {
                    request: Some(_),
                    ..
                })
            ),
            "{lost}"
        );
    }
    // Once they have been received, the client sends again.
    let reply = client.query("balance", "nia", "").unwrap();
    assert!(matches!(&reply, Reply::Answer { body, .. } if number(body) == 0));
    drop(client);
    drop(proxy);
    live.stop();
}

#[test]
fn twenty_reconnecting_clients_spread_attempts_after_simultaneous_goaway() {
    use std::collections::BTreeSet;
    use std::sync::Barrier;
    use zr_wire::frame::{self, ServerHello};

    const CLIENTS: usize = 20;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let ready_to_goaway = Arc::new(Barrier::new(CLIENTS));
    let goaway_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let reconnect_offsets: Arc<Mutex<Vec<Duration>>> = Arc::new(Mutex::new(Vec::new()));

    let server = {
        let ready_to_goaway = Arc::clone(&ready_to_goaway);
        let goaway_at = Arc::clone(&goaway_at);
        let reconnect_offsets = Arc::clone(&reconnect_offsets);
        thread::spawn(move || {
            let mut handlers = Vec::new();
            for _ in 0..CLIENTS {
                let (mut stream, _) = listener.accept().unwrap();
                let barrier = Arc::clone(&ready_to_goaway);
                let goaway_at = Arc::clone(&goaway_at);
                handlers.push(thread::spawn(move || {
                    let mut opening = [0u8; PREFACE.len() + 5 + frame::CLIENT_HELLO_LEN];
                    stream.read_exact(&mut opening).unwrap();
                    let mut hello = Vec::new();
                    frame::put_server_hello(&mut hello, &ServerHello::new()).unwrap();
                    stream.write_all(&hello).unwrap();
                    stream.flush().unwrap();

                    // Wait for the client's query frame so every client is
                    // blocked waiting for its reply when GOAWAY fires.
                    let mut hdr = [0u8; 4];
                    stream.read_exact(&mut hdr).unwrap();
                    let len = u32::from_le_bytes(hdr) as usize;
                    let mut body = vec![0u8; len];
                    stream.read_exact(&mut body).unwrap();

                    barrier.wait();
                    {
                        let mut slot = lock(&goaway_at);
                        slot.get_or_insert_with(Instant::now);
                    }
                    let mut goaway = Vec::new();
                    frame::put_goaway(
                        &mut goaway,
                        zr_core::RefusalCode::ShuttingDown,
                        "restarting",
                    );
                    let _ = stream.write_all(&goaway);
                    let _ = stream.flush();
                }));
            }

            // Accept the 20 reconnecting sockets and answer their replayed query.
            for _ in 0..CLIENTS {
                let (mut stream, _) = listener.accept().unwrap();
                let accepted_at = Instant::now();
                let origin = lock(&goaway_at).unwrap_or(accepted_at);
                lock(&reconnect_offsets).push(accepted_at.saturating_duration_since(origin));

                let reconnect_offsets = Arc::clone(&reconnect_offsets);
                let _ = &reconnect_offsets;
                handlers.push(thread::spawn(move || {
                    let mut opening = [0u8; PREFACE.len() + 5 + frame::CLIENT_HELLO_LEN];
                    stream.read_exact(&mut opening).unwrap();
                    let mut hello = Vec::new();
                    frame::put_server_hello(&mut hello, &ServerHello::new()).unwrap();
                    stream.write_all(&hello).unwrap();
                    stream.flush().unwrap();

                    let mut hdr = [0u8; 4];
                    stream.read_exact(&mut hdr).unwrap();
                    let len = u32::from_le_bytes(hdr) as usize;
                    let mut body = vec![0u8; len];
                    stream.read_exact(&mut body).unwrap();
                    let mut dec = FrameDecoder::new(Direction::ToServer, FrameLimits::default());
                    let mut full = Vec::with_capacity(4 + len);
                    full.extend_from_slice(&hdr);
                    full.extend_from_slice(&body);
                    let mut slice = full.as_slice();
                    let raw = dec.decode(&mut slice).unwrap().unwrap();
                    let ClientFrame::Message(msg) = ClientFrame::parse(raw).unwrap() else {
                        panic!("expected replayed query message");
                    };
                    let mut out = Vec::new();
                    frame::put_outbound(
                        &mut out,
                        &Outbound::new(
                            msg.request,
                            Reply::Answer {
                                position: Position {
                                    partition: 0,
                                    lsn: zr_core::Lsn(1),
                                },
                                body: bytes::Bytes::from_static(b"ok"),
                            },
                        ),
                        usize::MAX,
                    )
                    .unwrap();
                    stream.write_all(&out).unwrap();
                    stream.flush().unwrap();
                }));
            }

            for h in handlers {
                h.join().unwrap();
            }
        })
    };

    let clients: Vec<_> = (0..CLIENTS)
        .map(|_| {
            let mut c = Client::connect(addr).unwrap();
            c.set_keepalive(None).unwrap();
            c.set_reconnect(Some(Duration::from_secs(5))).unwrap();
            c
        })
        .collect();

    let handles: Vec<_> = clients
        .into_iter()
        .map(|mut c| {
            thread::spawn(move || {
                let reply = c.query("balance", "alice", "").unwrap();
                assert!(matches!(reply, Reply::Answer { .. }), "{reply:?}");
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }
    server.join().unwrap();

    let mut offsets = lock(&reconnect_offsets).clone();
    offsets.sort();
    assert_eq!(offsets.len(), CLIENTS);
    let min = offsets[0];
    let max = offsets[CLIENTS - 1];
    let spread = max.saturating_sub(min);
    let buckets: BTreeSet<u128> = offsets.iter().map(|d| d.as_millis() / 2).collect();
    assert!(
        max < Duration::from_secs(10),
        "reconnect took too long: min={min:?}, max={max:?}, offsets={offsets:?}"
    );
    assert!(
        spread >= Duration::from_millis(4) && buckets.len() >= 4,
        "expected jittered reconnect spread across [0, 20 ms], got spread={spread:?}, buckets={buckets:?}, offsets={offsets:?}"
    );
}
