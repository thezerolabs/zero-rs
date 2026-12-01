//! The links between the replicas of a group.
//!
//! The replica of a partition on one node talks to the same partition's
//! replica on every other node of its group. The messages of all the
//! partitions of a node go over one set of links, since each message says
//! which partition it is for. A link only carries bytes, a message at a
//! time; the runtime encodes and decodes them.
//!
//! [`PeerLinks`] is what the runtime asks of the links, so that a test or a
//! simulator can carry the messages its own way. [`TcpLinks`] carries them
//! over plain TCP, with a thread for each peer it sends to and one for each
//! connection it reads from.
//!
//! Nothing a link holds grows without limit. Each peer has a queue of a set
//! number of messages, and a message that finds it full is dropped, as a
//! network may drop it: the protocol sends again what matters. A peer that
//! cannot be reached is tried again after a pause that doubles, up to
//! [`LinkConfig::max_backoff`], and what is sent to it meanwhile is dropped.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bytes::Bytes;

/// Where a node's links hand the messages that arrive.
pub trait Inbound: Send + Sync + 'static {
    /// Takes one message as it arrived. It must not block: a message that
    /// finds no room is dropped.
    fn deliver(&self, message: Bytes);
}

/// The links of one node to the other replicas of its group.
pub trait PeerLinks: Send + Sync + 'static {
    /// Starts carrying messages, and hands what arrives to `inbound`.
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()>;

    /// Queues one message for replica `to`. It never blocks. Returns false
    /// if the message was dropped: the link is full or down, or there is no
    /// such peer.
    fn send(&self, to: u16, message: Bytes) -> bool;

    /// Stops carrying messages. The link threads end soon after.
    fn stop(&self);
}

/// The limits of [`TcpLinks`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkConfig {
    /// How many messages wait for one peer before more are dropped.
    pub queue: usize,
    /// The longest message taken from a peer. A peer that sends a longer
    /// one has its connection closed.
    pub max_message: usize,
    /// How many connections from peers are read at once. More are closed
    /// as they come.
    pub max_inbound: usize,
    /// The longest pause before a peer that could not be reached is tried
    /// again.
    pub max_backoff: Duration,
}

impl Default for LinkConfig {
    fn default() -> LinkConfig {
        LinkConfig {
            queue: 4096,
            max_message: 4 << 20,
            max_inbound: 64,
            max_backoff: Duration::from_secs(1),
        }
    }
}

/// What a node's links did, counted from their start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkStats {
    /// Messages written to a peer's connection.
    pub sent: u64,
    /// Messages read from peers.
    pub received: u64,
    /// Messages dropped: their peer's queue was full, or the peer could
    /// not be reached.
    pub dropped: u64,
    /// Connections made to peers.
    pub connects: u64,
    /// Connections from peers closed: too many at once, or a message too
    /// long.
    pub refused: u64,
}

/// How long a link thread waits before it looks whether it is to stop.
const POLL: Duration = Duration::from_millis(50);
/// How long a link waits for a connection to a peer.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// How long a write to a peer may take before its connection is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// The first pause before a peer that could not be reached is tried again.
const FIRST_BACKOFF: Duration = Duration::from_millis(10);
/// How many bytes a link gathers into one write.
const GATHER: usize = 256 * 1024;

#[derive(Default)]
struct State {
    stop: AtomicBool,
    sent: AtomicU64,
    received: AtomicU64,
    dropped: AtomicU64,
    connects: AtomicU64,
    refused: AtomicU64,
    /// Connections from peers being read.
    inbound: AtomicUsize,
}

/// Links over plain TCP: a listener for the peers, and a connection to each
/// of them made by a thread of its own.
///
/// A message goes on the wire as its length, four bytes little-endian, then
/// the message. Nothing is encrypted or authenticated: the links are for a
/// network the group trusts (DX0550).
pub struct TcpLinks {
    me: u16,
    peers: Vec<SocketAddr>,
    cfg: LinkConfig,
    local: SocketAddr,
    listener: Mutex<Option<TcpListener>>,
    queues: Vec<Option<SyncSender<Bytes>>>,
    receivers: Mutex<Vec<Option<Receiver<Bytes>>>>,
    state: Arc<State>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl TcpLinks {
    /// Links for replica `me` of a group whose replicas listen at `peers`,
    /// in the order of their numbers. Listens at `peers[me]` at once.
    pub fn bind(me: u16, peers: Vec<SocketAddr>, cfg: LinkConfig) -> io::Result<TcpLinks> {
        let at = peers
            .get(usize::from(me))
            .copied()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no address for me"))?;
        TcpLinks::new(me, TcpListener::bind(at)?, peers, cfg)
    }

    /// Links for replica `me`, which listens on `listener`, of a group whose
    /// replicas listen at `peers`. For a group whose listeners are bound
    /// before their addresses are known, as on port 0.
    pub fn new(
        me: u16,
        listener: TcpListener,
        peers: Vec<SocketAddr>,
        cfg: LinkConfig,
    ) -> io::Result<TcpLinks> {
        if usize::from(me) >= peers.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the replica number is past the list of peers",
            ));
        }
        let local = listener.local_addr()?;
        let mut queues = Vec::with_capacity(peers.len());
        let mut receivers = Vec::with_capacity(peers.len());
        for at in 0..peers.len() {
            if at == usize::from(me) {
                queues.push(None);
                receivers.push(None);
            } else {
                let (tx, rx) = sync_channel(cfg.queue.max(1));
                queues.push(Some(tx));
                receivers.push(Some(rx));
            }
        }
        Ok(TcpLinks {
            me,
            peers,
            cfg,
            local,
            listener: Mutex::new(Some(listener)),
            queues,
            receivers: Mutex::new(receivers),
            state: Arc::new(State::default()),
            threads: Mutex::new(Vec::new()),
        })
    }

    /// The address this node listens at.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// What the links have done.
    pub fn stats(&self) -> LinkStats {
        let s = &self.state;
        LinkStats {
            sent: s.sent.load(Ordering::Relaxed),
            received: s.received.load(Ordering::Relaxed),
            dropped: s.dropped.load(Ordering::Relaxed),
            connects: s.connects.load(Ordering::Relaxed),
            refused: s.refused.load(Ordering::Relaxed),
        }
    }
}

fn spawn(name: String, run: impl FnOnce() + Send + 'static) -> io::Result<JoinHandle<()>> {
    std::thread::Builder::new().name(name).spawn(run)
}

impl PeerLinks for TcpLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        let Some(listener) = lock(&self.listener).take() else {
            return Err(io::Error::other("the links have started already"));
        };
        listener.set_nonblocking(true)?;
        let mut threads = lock(&self.threads);
        let state = self.state.clone();
        let cfg = self.cfg;
        let me = self.me;
        threads.push(spawn(format!("zr-links-{me}"), move || {
            accept(&state, &listener, &inbound, cfg)
        })?);
        let mut receivers = lock(&self.receivers);
        for (at, rx) in receivers.iter_mut().enumerate() {
            let Some(rx) = rx.take() else { continue };
            let state = self.state.clone();
            let addr = self.peers[at];
            threads.push(spawn(format!("zr-link-{me}-{at}"), move || {
                send(&state, addr, &rx, cfg)
            })?);
        }
        Ok(())
    }

    fn send(&self, to: u16, message: Bytes) -> bool {
        let Some(Some(tx)) = self.queues.get(usize::from(to)) else {
            return false;
        };
        match tx.try_send(message) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.state.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    fn stop(&self) {
        self.state.stop.store(true, Ordering::SeqCst);
        let threads: Vec<JoinHandle<()>> = lock(&self.threads).drain(..).collect();
        for handle in threads {
            let _ = handle.join();
        }
        // The readers end within a poll; they hold nothing to wait for.
        let deadline = Instant::now() + 4 * POLL;
        while self.state.inbound.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            std::thread::sleep(POLL / 10);
        }
    }
}

impl Drop for TcpLinks {
    fn drop(&mut self) {
        self.stop();
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The body of the thread that takes connections from peers.
fn accept(state: &Arc<State>, listener: &TcpListener, inbound: &Arc<dyn Inbound>, cfg: LinkConfig) {
    while !state.stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                if state.inbound.load(Ordering::SeqCst) >= cfg.max_inbound
                    || stream.set_nonblocking(false).is_err()
                    || stream.set_read_timeout(Some(POLL)).is_err()
                {
                    state.refused.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                state.inbound.fetch_add(1, Ordering::SeqCst);
                let state2 = state.clone();
                let inbound = inbound.clone();
                let started = spawn("zr-link-in".to_string(), move || {
                    read(&state2, stream, &*inbound, cfg);
                    state2.inbound.fetch_sub(1, Ordering::SeqCst);
                });
                if started.is_err() {
                    state.inbound.fetch_sub(1, Ordering::SeqCst);
                    state.refused.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(POLL / 5),
            Err(_) => std::thread::sleep(POLL / 5),
        }
    }
}

/// Fills `buf` from `stream`, waiting out read timeouts until the links
/// stop. Returns false at the end of the stream, on an error or at a stop.
fn fill(state: &State, stream: &mut TcpStream, buf: &mut [u8]) -> bool {
    let mut got = 0;
    while got < buf.len() {
        if state.stop.load(Ordering::Relaxed) {
            return false;
        }
        match stream.read(&mut buf[got..]) {
            Ok(0) => return false,
            Ok(n) => got += n,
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
    true
}

/// The body of a thread that reads the messages of one connection.
fn read(state: &State, mut stream: TcpStream, inbound: &dyn Inbound, cfg: LinkConfig) {
    let mut head = [0u8; 4];
    while fill(state, &mut stream, &mut head) {
        let len = u32::from_le_bytes(head) as usize;
        if len == 0 || len > cfg.max_message {
            state.refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut body = vec![0u8; len];
        if !fill(state, &mut stream, &mut body) {
            return;
        }
        state.received.fetch_add(1, Ordering::Relaxed);
        inbound.deliver(Bytes::from(body));
    }
}

/// The body of the thread that sends to one peer.
fn send(state: &State, addr: SocketAddr, rx: &Receiver<Bytes>, cfg: LinkConfig) {
    let mut conn: Option<TcpStream> = None;
    let mut backoff = FIRST_BACKOFF;
    let mut retry_at = Instant::now();
    let mut buf = Vec::new();
    while !state.stop.load(Ordering::Relaxed) {
        let first = match rx.recv_timeout(POLL) {
            Ok(message) => message,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        buf.clear();
        let mut count = 1u64;
        put(&mut buf, &first);
        while buf.len() < GATHER {
            let Ok(message) = rx.try_recv() else { break };
            put(&mut buf, &message);
            count += 1;
        }
        if conn.is_none() {
            let now = Instant::now();
            if now < retry_at {
                state.dropped.fetch_add(count, Ordering::Relaxed);
                continue;
            }
            match connect(addr) {
                Ok(stream) => {
                    state.connects.fetch_add(1, Ordering::Relaxed);
                    backoff = FIRST_BACKOFF;
                    conn = Some(stream);
                }
                Err(_) => {
                    retry_at = now + backoff;
                    backoff = (backoff * 2).min(cfg.max_backoff.max(FIRST_BACKOFF));
                    state.dropped.fetch_add(count, Ordering::Relaxed);
                    continue;
                }
            }
        }
        let Some(stream) = conn.as_mut() else {
            continue;
        };
        if stream.write_all(&buf).is_ok() {
            state.sent.fetch_add(count, Ordering::Relaxed);
        } else {
            conn = None;
            retry_at = Instant::now() + backoff;
            state.dropped.fetch_add(count, Ordering::Relaxed);
        }
    }
}

fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
    stream.set_nodelay(true)?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    Ok(stream)
}

fn put(buf: &mut Vec<u8>, message: &[u8]) {
    buf.extend_from_slice(&(message.len() as u32).to_le_bytes());
    buf.extend_from_slice(message);
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Collect(Mutex<Vec<Bytes>>);

    impl Inbound for Collect {
        fn deliver(&self, message: Bytes) {
            lock(&self.0).push(message);
        }
    }

    fn pair() -> (TcpLinks, TcpLinks, Arc<Collect>, Arc<Collect>) {
        let a = TcpListener::bind("127.0.0.1:0").unwrap();
        let b = TcpListener::bind("127.0.0.1:0").unwrap();
        let peers = vec![a.local_addr().unwrap(), b.local_addr().unwrap()];
        let cfg = LinkConfig {
            queue: 8,
            ..LinkConfig::default()
        };
        let la = TcpLinks::new(0, a, peers.clone(), cfg).unwrap();
        let lb = TcpLinks::new(1, b, peers, cfg).unwrap();
        let ca = Arc::new(Collect(Mutex::new(Vec::new())));
        let cb = Arc::new(Collect(Mutex::new(Vec::new())));
        la.start(ca.clone()).unwrap();
        lb.start(cb.clone()).unwrap();
        (la, lb, ca, cb)
    }

    fn wait_for(what: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !what() {
            assert!(Instant::now() < deadline, "timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn messages_go_both_ways_in_the_order_they_were_sent() {
        let (la, lb, ca, cb) = pair();
        for i in 0..5u8 {
            while !la.send(1, Bytes::from(vec![i; 3])) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert!(lb.send(0, Bytes::from_static(b"back")));
        wait_for(|| lock(&cb.0).len() == 5 && lock(&ca.0).len() == 1);
        let got: Vec<Bytes> = lock(&cb.0).clone();
        assert_eq!(
            got,
            (0..5u8)
                .map(|i| Bytes::from(vec![i; 3]))
                .collect::<Vec<_>>()
        );
        assert_eq!(lock(&ca.0)[0], Bytes::from_static(b"back"));
        assert!(!la.send(0, Bytes::from_static(b"to myself")));
        assert!(!la.send(7, Bytes::from_static(b"to nobody")));
        la.stop();
        lb.stop();
        assert_eq!(la.stats().sent, 5);
        assert_eq!(lb.stats().received, 5);
    }

    #[test]
    fn a_peer_that_cannot_be_reached_costs_dropped_messages_and_nothing_more() {
        let a = TcpListener::bind("127.0.0.1:0").unwrap();
        // A port nobody listens on any more.
        let gone = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let cfg = LinkConfig {
            queue: 4,
            ..LinkConfig::default()
        };
        let links = TcpLinks::new(0, a, vec![SocketAddr::from(([127, 0, 0, 1], 0)), gone], cfg);
        let links = links.unwrap();
        links
            .start(Arc::new(Collect(Mutex::new(Vec::new()))))
            .unwrap();
        let mut taken = 0;
        for _ in 0..1000 {
            taken += u64::from(links.send(1, Bytes::from_static(b"hello")));
        }
        // The queue holds four at most; the rest were dropped at once.
        assert!(taken < 1000);
        wait_for(|| links.stats().dropped == 1000);
        assert_eq!(links.stats().sent, 0);
        links.stop();
    }

    #[test]
    fn a_peer_that_sends_a_message_too_long_is_cut_off() {
        let (la, lb, _ca, cb) = pair();
        let mut raw = TcpStream::connect(lb.local_addr()).unwrap();
        raw.write_all(&(u32::MAX).to_le_bytes()).unwrap();
        wait_for(|| lb.stats().refused == 1);
        // Its own peers are still heard.
        assert!(la.send(1, Bytes::from_static(b"still here")));
        wait_for(|| lock(&cb.0).len() == 1);
        la.stop();
        lb.stop();
    }
}
