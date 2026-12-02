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
    BatchCmd, Client, ClientError, FrameLimits, IdemKey, Kind, Message, Outbound, Position, Reply,
};
use zr_core::{Log, PartitionId, SnapshotStore, StoreError};
use zr_runtime::{Outcome, Runtime, RuntimeError, Storage};
use zr_server::{Protocol, Server};
use zr_testkit::ledger::{Command, Query};
use zr_testkit::{Ledger, MemLog};
use zr_wire::PREFACE;
use zr_wire::frame::{ClientFrame, Direction, FrameDecoder};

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
    accepted: AtomicUsize,
    /// Every frame the clients sent, as the proxy read them.
    seen: Mutex<Vec<ClientFrame>>,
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
            accepted: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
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
    let (client_in, server_out) = (client.try_clone().unwrap(), server.try_clone().unwrap());
    let up = {
        let (shared, cut) = (Arc::clone(&shared), Arc::clone(&cut));
        thread::spawn(move || pump(client_in, server_out, &shared, &cut, true))
    };
    pump(server, client, &shared, &cut, false);
    let _ = up.join();
}

/// Moves bytes one way until either end is gone, as the proxy has been
/// told to. What goes to the server is read as frames on the way.
fn pump(mut from: TcpStream, mut to: TcpStream, shared: &Shared, cut: &AtomicBool, up: bool) {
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
                lock(&shared.seen).push(frame);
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
}

/// A server, and the runtime behind it, of one partition on kept logs.
struct Live {
    runtime: Runtime<Ledger>,
    server: Server,
}

impl Live {
    fn start(logs: &[MemLog]) -> Live {
        let runtime = Runtime::builder(Ledger)
            .partitions(1)
            .storage(Kept {
                logs: logs.to_vec(),
            })
            .start()
            .unwrap();
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, "127.0.0.1:0".parse().unwrap())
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
        took < KEEPALIVE + PONG_WAIT + Duration::from_secs(3),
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
    let (mut client, reply) = call.join().unwrap();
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
    let keepalive = Duration::from_secs(3);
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

    // Before the interval has passed there is nothing to do.
    client.keep_alive().unwrap();
    assert_eq!(proxy.pings(), 0);
    thread::sleep(KEEPALIVE + Duration::from_millis(50));
    let started = Instant::now();
    client.keep_alive().unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    until("the ping has gone out", || proxy.pings() == 1);

    // Once the network has gone, keeping alive finds out without ever
    // waiting for the server.
    proxy.set(Pass::Drop, Pass::Drop);
    let deadline = Instant::now() + PATIENCE;
    let error = loop {
        let started = Instant::now();
        match client.keep_alive() {
            Ok(()) => {}
            Err(error) => break error,
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(Instant::now() < deadline, "the silence was never noticed");
        thread::sleep(TICK);
    };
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
        took < KEEPALIVE + PONG_WAIT + window + Duration::from_secs(3),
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
    assert!(started.elapsed() < Duration::from_secs(1));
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

    let (mut client, first) = within(move || {
        let first = client.recv();
        (client, first)
    });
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
