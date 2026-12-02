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
//! over TCP, with a thread for each peer it sends to and one for each
//! connection it reads from. As [`TcpLinks::new`] makes them they are plain
//! TCP. Given a [`LinkSecurity`], they first set up each connection with it:
//! `zero-rs-server`'s TLS links do so to encrypt every connection and prove
//! which replica is at each end (D392).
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

/// A connection between two replicas once it is set up: what a link writes
/// its messages to, or reads them from.
///
/// Its reads and writes time out as the TCP connection under it does, and
/// the link waits a timeout out and tries again. Bytes from the peer that
/// the stream cannot take, such as a TLS record that does not decrypt, are
/// an error of kind [`io::ErrorKind::InvalidData`]: the link closes that
/// connection and counts it as refused.
pub trait LinkStream: Read + Write + Send {}

impl<T: Read + Write + Send> LinkStream for T {}

/// What sets up each connection between replicas before messages go over
/// it, and proves which replica is at the other end. [`TcpLinks::secured`]
/// runs the links over one.
///
/// Both calls get a TCP connection whose reads time out often, and
/// `give_up`, which says when to stop waiting: the links are stopping, or
/// the setup has taken too long. An error closes the connection and is
/// counted; a node that was dialling tries again after a pause that
/// doubles.
pub trait LinkSecurity: Send + Sync + 'static {
    /// Sets up a connection this node made to replica `to`. It fails unless
    /// the other end proves it is `to` and has taken the connection.
    fn dial(
        &self,
        to: u16,
        tcp: TcpStream,
        give_up: &dyn Fn() -> bool,
    ) -> io::Result<Box<dyn LinkStream>>;

    /// Sets up a connection a peer made to this node, and returns the
    /// replica the peer proved it is. Each message read from the connection
    /// must then name that replica as its sender (D394).
    fn accept(
        &self,
        tcp: TcpStream,
        give_up: &dyn Fn() -> bool,
    ) -> io::Result<(Box<dyn LinkStream>, u16)>;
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
    /// as they come. A connection that is not set up within two seconds is
    /// closed and gives its slot back: over plain TCP, where there is no
    /// setup, one that has not brought its first whole message by then.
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
    /// Connections made to peers and set up.
    pub connects: u64,
    /// Connections to peers that could not be made or set up: the peer was
    /// down, or could not prove it is the replica dialled. Each is tried
    /// again after a pause.
    pub failed: u64,
    /// Connections from peers closed: too many at once, a setup that
    /// failed or took too long, over plain TCP a first whole message that
    /// did not come in the time a setup may take, bytes the stream could
    /// not take, a message too long, or a message that names another sender
    /// than the replica the peer proved it is.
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
/// How long a [`LinkSecurity`] may take to set up a connection, and a
/// connection over plain TCP to bring its first whole message.
const SETUP_TIMEOUT: Duration = Duration::from_secs(2);

/// Where a message names its sender: the replica number in the header that
/// every message of the cluster begins with (`zr_cluster::Message`), after
/// a tag of one byte, the cluster of eight and the partition of four.
const SENDER_AT: usize = 13;

#[derive(Default)]
struct State {
    stop: AtomicBool,
    sent: AtomicU64,
    received: AtomicU64,
    dropped: AtomicU64,
    connects: AtomicU64,
    failed: AtomicU64,
    refused: AtomicU64,
    /// Connections from peers being read.
    inbound: AtomicUsize,
}

/// What every thread of a node's links knows of the node.
#[derive(Clone)]
struct Node {
    me: u16,
    /// How many replicas the group has.
    replicas: usize,
    cfg: LinkConfig,
    security: Option<Arc<dyn LinkSecurity>>,
}

/// Links over TCP: a listener for the peers, and a connection to each of
/// them made by a thread of its own.
///
/// A message goes on the wire as its length, four bytes little-endian, then
/// the message. As [`TcpLinks::bind`] and [`TcpLinks::new`] make them,
/// nothing is encrypted or authenticated: the links are for a network the
/// group trusts (D351). [`TcpLinks::secured`] runs them over a
/// [`LinkSecurity`] instead, as `zero-rs-server`'s TLS links do for a
/// network the group does not trust (D392).
pub struct TcpLinks {
    me: u16,
    peers: Vec<SocketAddr>,
    cfg: LinkConfig,
    local: SocketAddr,
    listener: Mutex<Option<TcpListener>>,
    queues: Vec<Option<SyncSender<Bytes>>>,
    receivers: Mutex<Vec<Option<Receiver<Bytes>>>>,
    security: Option<Arc<dyn LinkSecurity>>,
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
        if peers.len() > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "more peers than there are replica numbers",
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
            security: None,
            state: Arc::new(State::default()),
            threads: Mutex::new(Vec::new()),
        })
    }

    /// The same links, with each connection set up by `security` before a
    /// message goes over it. A peer must prove which replica it is, and each
    /// message it sends must name that replica as its sender (D394). It
    /// takes the place of any security given before, and is for links that
    /// have not started.
    pub fn secured(mut self, security: Arc<dyn LinkSecurity>) -> TcpLinks {
        self.security = Some(security);
        self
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
            failed: s.failed.load(Ordering::Relaxed),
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
        let me = self.me;
        let node = Node {
            me,
            replicas: self.peers.len(),
            cfg: self.cfg,
            security: self.security.clone(),
        };
        let (state, accepting) = (self.state.clone(), node.clone());
        threads.push(spawn(format!("zr-links-{me}"), move || {
            accept(&state, &listener, &inbound, &accepting)
        })?);
        let mut receivers = lock(&self.receivers);
        for (at, rx) in receivers.iter_mut().enumerate() {
            let Some(rx) = rx.take() else { continue };
            let (state, sending) = (self.state.clone(), node.clone());
            let addr = self.peers[at];
            // `new` holds the peers to the replica numbers.
            let to = at as u16;
            threads.push(spawn(format!("zr-link-{me}-{at}"), move || {
                send(&state, to, addr, &rx, &sending)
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
fn accept(state: &Arc<State>, listener: &TcpListener, inbound: &Arc<dyn Inbound>, node: &Node) {
    while !state.stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                if state.inbound.load(Ordering::SeqCst) >= node.cfg.max_inbound
                    || prepare(&stream).is_err()
                {
                    state.refused.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                state.inbound.fetch_add(1, Ordering::SeqCst);
                let state2 = state.clone();
                let inbound = inbound.clone();
                let node = node.clone();
                let started = spawn("zr-link-in".to_string(), move || {
                    take(&state2, stream, &*inbound, &node);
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

/// Readies a connection from a peer: blocking, with reads that time out
/// often enough for its thread to see the links stop, and writes, which
/// only a setup makes, that time out as a link's do.
fn prepare(stream: &TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(POLL))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    stream.set_nodelay(true)
}

/// The body of a thread that takes one connection from a peer: it sets the
/// connection up as the node's security says, then reads its messages.
///
/// The setup must end within [`SETUP_TIMEOUT`]. Over plain TCP there is no
/// setup, and the connection must bring its first whole message as soon,
/// so that a connection that says nothing gives its slot back as it does
/// over a security (D397).
fn take(state: &State, mut tcp: TcpStream, inbound: &dyn Inbound, node: &Node) {
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let Some(security) = &node.security else {
        return read(state, &mut tcp, None, Some(deadline), inbound, node.cfg);
    };
    let give_up = || state.stop.load(Ordering::Relaxed) || Instant::now() >= deadline;
    match security.accept(tcp, &give_up) {
        // A peer that proves to be this node, or no replica of the group,
        // is not one of its peers.
        Ok((mut stream, peer)) if peer != node.me && usize::from(peer) < node.replicas => {
            read(state, &mut *stream, Some(peer), None, inbound, node.cfg);
        }
        _ if state.stop.load(Ordering::Relaxed) => {}
        _ => {
            state.refused.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Whether an error only says that a read or a write timed out or was
/// interrupted, so that it is to be tried again.
fn waits(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// Fills `buf` from `stream`, waiting out read timeouts until the links
/// stop, or until `by` if it is given. Returns false at the end of the
/// stream, on an error, at a stop or at `by`. Bytes the stream could not
/// take, and bytes that have not all come by `by`, count the connection as
/// refused; a stop counts nothing.
fn fill<S: Read + ?Sized>(
    state: &State,
    stream: &mut S,
    buf: &mut [u8],
    by: Option<Instant>,
) -> bool {
    let mut got = 0;
    while got < buf.len() {
        if state.stop.load(Ordering::Relaxed) {
            return false;
        }
        if by.is_some_and(|by| Instant::now() >= by) {
            state.refused.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        match stream.read(&mut buf[got..]) {
            Ok(0) => return false,
            Ok(n) => got += n,
            Err(e) if waits(&e) => {}
            Err(e) => {
                if e.kind() == io::ErrorKind::InvalidData {
                    state.refused.fetch_add(1, Ordering::Relaxed);
                }
                return false;
            }
        }
    }
    true
}

/// The replica a message says it is from.
fn sender(message: &[u8]) -> Option<u16> {
    let at = message.get(SENDER_AT..SENDER_AT + 2)?;
    Some(u16::from_le_bytes([at[0], at[1]]))
}

/// Reads the messages of one connection. With `peer`, the replica the
/// connection proved it is, each message must name it as its sender: the
/// connection is proven, but the runtime believes the sender a message
/// names (D394). With `first_by`, the first message must have come whole
/// by then, or the connection is closed and counted as refused.
fn read<S: Read + ?Sized>(
    state: &State,
    stream: &mut S,
    peer: Option<u16>,
    first_by: Option<Instant>,
    inbound: &dyn Inbound,
    cfg: LinkConfig,
) {
    let mut by = first_by;
    let mut head = [0u8; 4];
    while fill(state, stream, &mut head, by) {
        let len = u32::from_le_bytes(head) as usize;
        if len == 0 || len > cfg.max_message {
            state.refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut body = vec![0u8; len];
        if !fill(state, stream, &mut body, by) {
            return;
        }
        by = None;
        if peer.is_some_and(|peer| sender(&body) != Some(peer)) {
            state.refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        state.received.fetch_add(1, Ordering::Relaxed);
        inbound.deliver(Bytes::from(body));
    }
}

/// The body of the thread that sends to replica `to`, at `addr`.
fn send(state: &State, to: u16, addr: SocketAddr, rx: &Receiver<Bytes>, node: &Node) {
    let mut conn: Option<Box<dyn LinkStream>> = None;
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
            if Instant::now() < retry_at {
                state.dropped.fetch_add(count, Ordering::Relaxed);
                continue;
            }
            match open(state, to, addr, node.security.as_deref()) {
                Ok(stream) => {
                    state.connects.fetch_add(1, Ordering::Relaxed);
                    backoff = FIRST_BACKOFF;
                    conn = Some(stream);
                }
                Err(_) => {
                    if !state.stop.load(Ordering::Relaxed) {
                        state.failed.fetch_add(1, Ordering::Relaxed);
                    }
                    // The pause counts from the failure, which a setup can
                    // be slow to reach.
                    retry_at = Instant::now() + backoff;
                    backoff = (backoff * 2).min(node.cfg.max_backoff.max(FIRST_BACKOFF));
                    state.dropped.fetch_add(count, Ordering::Relaxed);
                    continue;
                }
            }
        }
        let Some(stream) = conn.as_mut() else {
            continue;
        };
        if stream.write_all(&buf).and_then(|()| stream.flush()).is_ok() {
            state.sent.fetch_add(count, Ordering::Relaxed);
        } else {
            conn = None;
            retry_at = Instant::now() + backoff;
            state.dropped.fetch_add(count, Ordering::Relaxed);
        }
    }
}

/// Makes a connection to replica `to`, at `addr`, and sets it up as the
/// node's security says.
fn open(
    state: &State,
    to: u16,
    addr: SocketAddr,
    security: Option<&dyn LinkSecurity>,
) -> io::Result<Box<dyn LinkStream>> {
    let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
    stream.set_nodelay(true)?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    let Some(security) = security else {
        return Ok(Box::new(stream));
    };
    stream.set_read_timeout(Some(POLL))?;
    let deadline = Instant::now() + SETUP_TIMEOUT;
    security.dial(to, stream, &|| {
        state.stop.load(Ordering::Relaxed) || Instant::now() >= deadline
    })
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

    /// A message of the cluster from replica `from`.
    fn message_from(from: u16) -> Bytes {
        let mut out = Vec::new();
        zr_cluster::Message {
            cluster_id: 7,
            partition: 3,
            from,
            view: 1,
            body: zr_cluster::Body::StartViewChange,
        }
        .encode(&mut out);
        Bytes::from(out)
    }

    #[test]
    fn the_sender_is_read_where_the_cluster_writes_it() {
        assert_eq!(sender(&message_from(0x0201)), Some(0x0201));
        assert_eq!(sender(&message_from(0)), Some(0));
        assert_eq!(sender(&message_from(0)[..SENDER_AT + 1]), None);
    }

    /// A security that proves nothing: the dialler names itself in two
    /// bytes, and the other end believes it. It shows what the links do with
    /// what a security says.
    struct Named(u16);

    impl LinkSecurity for Named {
        fn dial(
            &self,
            _to: u16,
            mut tcp: TcpStream,
            _give_up: &dyn Fn() -> bool,
        ) -> io::Result<Box<dyn LinkStream>> {
            tcp.write_all(&self.0.to_le_bytes())?;
            Ok(Box::new(tcp))
        }

        fn accept(
            &self,
            mut tcp: TcpStream,
            give_up: &dyn Fn() -> bool,
        ) -> io::Result<(Box<dyn LinkStream>, u16)> {
            let mut name = [0u8; 2];
            let mut got = 0;
            while got < name.len() {
                if give_up() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                match tcp.read(&mut name[got..]) {
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(n) => got += n,
                    Err(e) if waits(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok((Box::new(tcp), u16::from_le_bytes(name)))
        }
    }

    #[test]
    fn over_secured_links_a_peer_is_held_to_the_replica_it_proved() {
        let listeners: Vec<TcpListener> = (0..3)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        let mut listeners = listeners.into_iter();
        let cfg = LinkConfig {
            queue: 8,
            ..LinkConfig::default()
        };
        let la = TcpLinks::new(0, listeners.next().unwrap(), peers.clone(), cfg).unwrap();
        let la = la.secured(Arc::new(Named(0)));
        let lb = TcpLinks::new(1, listeners.next().unwrap(), peers, cfg).unwrap();
        let lb = lb.secured(Arc::new(Named(1)));
        let ca = Arc::new(Collect(Mutex::new(Vec::new())));
        let cb = Arc::new(Collect(Mutex::new(Vec::new())));
        la.start(ca).unwrap();
        lb.start(cb.clone()).unwrap();
        assert!(la.send(1, message_from(0)));
        wait_for(|| lock(&cb.0).len() == 1);
        assert_eq!(la.stats().connects, 1);

        // A peer that proved it is replica 0 and sends a message from
        // replica 2 is cut off.
        let mut raw = TcpStream::connect(lb.local_addr()).unwrap();
        let mut bytes = 0u16.to_le_bytes().to_vec();
        put(&mut bytes, &message_from(2));
        raw.write_all(&bytes).unwrap();
        wait_for(|| lb.stats().refused == 1);
        // One that proves it is this node, or no replica of the group, is
        // refused before anything it sends is read.
        for (n, name) in [1u16, 3].into_iter().enumerate() {
            let mut raw = TcpStream::connect(lb.local_addr()).unwrap();
            let mut bytes = name.to_le_bytes().to_vec();
            put(&mut bytes, &message_from(name));
            raw.write_all(&bytes).unwrap();
            wait_for(|| lb.stats().refused == 2 + n as u64);
        }
        // What they sent was not taken; the peer is still heard.
        assert!(la.send(1, message_from(0)));
        wait_for(|| lock(&cb.0).len() == 2);
        assert!(lock(&cb.0).iter().all(|m| sender(m) == Some(0)));
        la.stop();
        lb.stop();
        assert_eq!(lb.stats().received, 2);
        assert_eq!(lb.stats().refused, 3);
    }
}
