//! One connection between a client the fuzz input speaks for and a carrier
//! on the server side, joined to a real [`Gateway`] the way the server's
//! edge joins them (D463).
//!
//! The client is one half of a [`MemConn`] pair, and the carrier drives the
//! other. Behind the gateway, a backend keeps every request it is given
//! until the input answers it, as the engine would: a command is accepted,
//! rejected or refused, a subscription is confirmed and then pushed to,
//! lags or is ended, and each request is answered once. The input decides
//! what the client sends and when, how fast it reads, when the clock moves
//! and which request is answered next.
//!
//! After every step the connection is driven until it comes to rest: until
//! a drive neither takes an event nor moves a byte and no timer of the
//! carrier is due. A connection that does not come to rest within a bound
//! that grows with the input fails the run. At the end the client closes
//! the connection, unless the carrier has ended it already, and then:
//!
//! - the carrier must be done;
//! - every byte it held for the client must be back in the server's budget,
//!   before the carrier is dropped and after, but for what the target says
//!   the carrier keeps for its client to come back to ([`Edge::keeps`]),
//!   which must be back once the carrier is dropped;
//! - the drives it took and the bytes it sent must be within bounds that
//!   grow with the input.
//!
//! The client's own work grows with the input too: what it has yet to send
//! is moved at most once more after it is queued, however few bytes a
//! write takes at a time ([`Unsent`]), and each write checks that. Each of
//! its turns visits only the streams it queued something on and those the
//! connection reported, not every stream the connection has had.
//!
//! A target whose carrier keeps a count of its subscriptions can have the
//! counts held to each other as well ([`Edge::watch_subscriptions`]): the
//! carrier's against the gateway's, and the gateway's against what the
//! backend was told, each time the connection comes to rest, and when the
//! connection has closed the backend must be left with no subscription.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use zr_core::{BlobRef, Lsn, Nanos, PartitionId, Position, Refusal, Timestamp};
use zr_gateway::testing::MemConn;
use zr_gateway::{
    Backend, Budget, Carrier, Checks, ConnEvent, ConnInfo, ConnState, Connection, Gateway, Kind,
    Limits, Message, Outbound, Read, Reply, RequestId, StreamError, StreamId, StreamKind,
    Transport,
};

use crate::input::{Input, Script};
use crate::values::refusal;
use crate::work::{Linear, note};

/// A millisecond.
pub const MILLI: Nanos = 1_000_000;
/// A second.
pub const SECOND: Nanos = 1_000_000_000;

/// The wall clock when the run begins: some time in 2026.
const WALL: u64 = 1_780_000_000 * SECOND;

/// How the server side is set up, read from the front of the input.
#[derive(Clone, Debug)]
pub struct Setup {
    /// The server's budget for what connections hold for their clients:
    /// 16 MiB, or for some inputs a budget so small that the carrier must
    /// shed what does not fit.
    pub budget: usize,
    /// The gateway's limits: the server's own, or ones small enough to be
    /// reached.
    pub limits: Limits,
    /// How many bytes either side may have in flight on a stream before
    /// its writes are cut short.
    pub window: usize,
    /// Whether the connection starts in TLS early data, until the input
    /// ends the handshake.
    pub early: bool,
}

impl Setup {
    /// Reads the setup from the input: one byte of flags, then what the
    /// flags ask for.
    pub fn read(input: &mut Input<'_>) -> Setup {
        let flags = input.byte();
        let budget = if flags & 1 == 0 {
            16 << 20
        } else {
            256 + usize::from(input.u16())
        };
        let limits = if flags & 2 == 0 {
            Limits::default()
        } else {
            Limits {
                max_name: 16,
                max_key: 16,
                max_payload: 64,
                max_credential: 64,
                max_blob: 256,
                max_in_flight: 2,
                max_subscriptions: 2,
            }
        };
        let window = if flags & 4 == 0 {
            64 * 1024
        } else {
            1 + usize::from(input.byte()) * 16
        };
        Setup {
            budget,
            limits,
            window,
            early: flags & 8 != 0,
        }
    }

    /// The setup most inputs get: the server's own settings.
    pub fn standard() -> Setup {
        Setup {
            budget: 16 << 20,
            limits: Limits::default(),
            window: 64 * 1024,
            early: false,
        }
    }
}

/// What one connection may cost, for each byte of input.
#[derive(Copy, Clone, Debug)]
pub struct Bounds {
    /// The times the carrier is driven, beyond one for each byte the
    /// server reads or writes.
    pub drives: Linear,
    /// The bytes it sends to the client.
    pub sent: Linear,
}

/// A request the backend was given and has not answered.
#[derive(Clone, Debug)]
enum Ask {
    Message {
        kind: Kind,
        request: RequestId,
        key: Bytes,
        /// For a subscribe: the backend has since been told to drop the
        /// subscription, so answering it puts none in place.
        dropped: bool,
    },
    Store {
        request: RequestId,
        len: u64,
    },
    Load {
        request: RequestId,
        blob: BlobRef,
    },
}

impl Ask {
    fn request(&self) -> RequestId {
        match self {
            Ask::Message { request, .. }
            | Ask::Store { request, .. }
            | Ask::Load { request, .. } => *request,
        }
    }
}

/// The backend behind the gateway: it keeps what it is given until the
/// input answers it.
///
/// It holds subscriptions as the engine does. A subscription is put in
/// place when its subscribe is answered, and goes when the backend ends it,
/// when its unsubscribe is answered, and when the backend is told to drop
/// it. What it is given under one request id it acts on in the order it was
/// given, so a drop that comes behind a subscribe not answered yet ends
/// that subscription as soon as it is made.
///
/// What it sends reaches the gateway at once. A notice that is still on its
/// way when something else arrives is not something a run can show.
///
/// The gateway takes a subscribe only under a request id above every id
/// the connection has sent (DX11013), so nothing the backend answers under
/// the id of a subscription can be about anything but that subscription,
/// whatever ids the client uses. What the gateway and the backend count is
/// held to each other for every input.
#[derive(Debug, Default)]
pub struct Waiting {
    asks: Vec<Ask>,
    /// Subscriptions that were confirmed, and the keys they were made with.
    subs: Vec<(RequestId, Bytes)>,
    /// Whether every request is refused as it arrives.
    refusing: bool,
    /// The requests the backend took.
    pub taken: u64,
    /// The subscribes among them.
    pub subscribes: u64,
}

/// What a backend was told about subscriptions, as counts: see
/// [`Waiting::agrees_with`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Told {
    /// The subscriptions it holds.
    pub held: usize,
    /// The subscribes it has not answered, without those it has since been
    /// told to drop.
    pub asked: usize,
    /// The unsubscribes it has not answered.
    pub ending: usize,
    /// The bytes of the keys of the subscriptions it holds and of those
    /// asked for.
    pub key_bytes: usize,
}

impl Waiting {
    fn take(&mut self, ask: Ask) -> Result<(), Refusal> {
        if self.refusing {
            return Err(Refusal::overloaded(10));
        }
        self.taken += 1;
        self.asks.push(ask);
        Ok(())
    }

    /// Makes the backend refuse every request as it arrives, or take them
    /// again.
    pub fn refuse_all(&mut self, refusing: bool) {
        self.refusing = refusing;
    }

    /// Answers one of the requests waiting, as the input says, and returns
    /// the answer. With none waiting, nothing is read and nothing returned.
    pub fn answer(&mut self, input: &mut Input<'_>) -> Option<Outbound> {
        if self.asks.is_empty() {
            return None;
        }
        // The engine answers what it is given under one request id in the
        // order it was given: a subscription before its unsubscribe.
        let request = self.asks[input.below(self.asks.len())].request();
        let first = self
            .asks
            .iter()
            .position(|ask| ask.request() == request)
            .expect("the request chosen is there");
        let ask = self.asks.remove(first);
        let refused = input.byte() % 8 == 7;
        let (request, reply) = match ask {
            Ask::Message {
                kind,
                request,
                key,
                dropped,
            } => {
                let reply = if refused {
                    Reply::Refused(refusal(input))
                } else {
                    match kind {
                        Kind::Command if input.byte() % 4 == 3 => {
                            Reply::Rejected { body: body(input) }
                        }
                        Kind::Command => Reply::Accepted {
                            position: position(input),
                            body: body(input),
                        },
                        Kind::Query => Reply::Answer {
                            position: position(input),
                            body: body(input),
                        },
                        Kind::Signal => Reply::Signalled,
                        Kind::Subscribe => {
                            if !dropped {
                                self.subs.push((request, key.clone()));
                            }
                            Reply::Subscribed {
                                mark: zr_core::Mark::whole(position(input)),
                            }
                        }
                        Kind::Unsubscribe => Reply::Unsubscribed,
                        Kind::WaitDurable | Kind::Boundaries => Reply::Refused(refusal(input)),
                        _ => Reply::Refused(refusal(input)),
                    }
                };
                if kind == Kind::Unsubscribe {
                    // Refused or not, the subscription is gone: the engine
                    // refuses an unsubscribe only once it has let go of its
                    // subscriptions.
                    self.subs
                        .retain(|(id, held)| !(*id == request && *held == key));
                }
                (request, reply)
            }
            Ask::Store { request, len } => {
                let reply = if refused {
                    Reply::Refused(refusal(input))
                } else {
                    let mut blob = BlobRef { hash: [0; 32], len };
                    blob.hash[..8].copy_from_slice(&input.u64().to_le_bytes());
                    Reply::BlobStored { blob }
                };
                (request, reply)
            }
            Ask::Load { request, blob } => {
                let reply = if refused {
                    Reply::Refused(refusal(input))
                } else {
                    Reply::Blob {
                        blob,
                        body: body(input),
                    }
                };
                (request, reply)
            }
        };
        Some(Outbound::new(request, reply))
    }

    /// Something for one of the subscriptions, as the input says: a push,
    /// or the notice that it lagged, which ends it. With no subscription,
    /// nothing is read and nothing returned.
    pub fn push(&mut self, input: &mut Input<'_>) -> Option<Outbound> {
        if self.subs.is_empty() {
            return None;
        }
        let at = input.below(self.subs.len());
        let (request, topic) = self.subs[at].clone();
        let reply = if input.byte() % 8 == 7 {
            self.subs.remove(at);
            Reply::Lagged {
                topic,
                position: position(input),
            }
        } else {
            Reply::Push {
                topic,
                place: zr_core::Place::index(position(input), 0),
                body: body(input),
            }
        };
        Some(Outbound::new(request, reply))
    }

    /// Ends one of the subscriptions from the server's side, as a partition
    /// that moves away does, and returns its request id and the refusal the
    /// gateway is to be told of it with. With no subscription, nothing is
    /// read and nothing returned.
    pub fn end(&mut self, input: &mut Input<'_>) -> Option<(RequestId, Refusal)> {
        if self.subs.is_empty() {
            return None;
        }
        let (request, _) = self.subs.remove(input.below(self.subs.len()));
        Some((request, refusal(input)))
    }

    /// What the backend was told about subscriptions, as counts.
    pub fn told(&self) -> Told {
        let mut told = Told {
            held: self.subs.len(),
            asked: 0,
            ending: 0,
            key_bytes: self.subs.iter().map(|(_, key)| key.len()).sum(),
        };
        for ask in &self.asks {
            match ask {
                Ask::Message {
                    kind: Kind::Subscribe,
                    key,
                    dropped: false,
                    ..
                } => {
                    told.asked += 1;
                    told.key_bytes += key.len();
                }
                Ask::Message {
                    kind: Kind::Unsubscribe,
                    ..
                } => told.ending += 1,
                _ => {}
            }
        }
        told
    }

    /// Fails the run unless what the backend was told agrees with
    /// `counted`, the subscriptions the gateway counts for the connection.
    /// Returns what the backend was told.
    ///
    /// The gateway counts a subscription from the moment its subscribe is
    /// queued, so the subscriptions the backend holds and those it was
    /// asked for must be as many as the gateway counts. For each
    /// unsubscribe that waits for its answer the two may differ by one: the
    /// gateway counts the subscription until the answer, and the backend
    /// may have ended it already, or may still be asked for one that the
    /// unsubscribe behind it ends.
    pub fn agrees_with(&self, name: &str, counted: usize) -> Told {
        let told = self.told();
        let backend = told.held + told.asked;
        assert!(
            backend <= counted + told.ending && counted <= backend + told.ending,
            "{name}: the gateway counts {counted} subscriptions, and the backend holds {} and \
             was asked for {} more, with {} unsubscribes waiting",
            told.held,
            told.asked,
            told.ending
        );
        told
    }

    /// How many subscriptions the backend would hold once it had answered
    /// everything that waits, in the order it was given and refusing none
    /// of it.
    pub fn left(&self) -> usize {
        let mut held: Vec<(RequestId, &Bytes)> =
            self.subs.iter().map(|(id, key)| (*id, key)).collect();
        for ask in &self.asks {
            match ask {
                Ask::Message {
                    kind: Kind::Subscribe,
                    request,
                    key,
                    dropped: false,
                } => held.push((*request, key)),
                Ask::Message {
                    kind: Kind::Unsubscribe,
                    request,
                    key,
                    ..
                } => held.retain(|(id, of)| !(id == request && *of == key)),
                _ => {}
            }
        }
        held.len()
    }
}

impl Backend for Waiting {
    fn partition_of(&self, _key: &[u8]) -> PartitionId {
        0
    }

    fn derive_idem(&self, domain: zr_core::IdemDomain, input: &[u8]) -> zr_core::IdemKey {
        zr_core::IdemDeriver::NONE.derive(domain, input)
    }

    fn route(&mut self, _conn: u64, message: Message) -> Result<(), Refusal> {
        let subscribe = message.kind == Kind::Subscribe;
        self.take(Ask::Message {
            kind: message.kind,
            request: message.request,
            key: message.key,
            dropped: false,
        })?;
        self.subscribes += u64::from(subscribe);
        Ok(())
    }

    fn drop_subscription(&mut self, _conn: u64, request: RequestId, key: Bytes) {
        self.subs
            .retain(|(id, held)| !(*id == request && *held == key));
        for ask in &mut self.asks {
            if let Ask::Message {
                kind: Kind::Subscribe,
                request: id,
                key: asked,
                dropped,
            } = ask
                && *id == request
                && *asked == key
            {
                *dropped = true;
            }
        }
    }

    fn store_blob(
        &mut self,
        _conn: u64,
        request: RequestId,
        _tenant: Bytes,
        data: Bytes,
    ) -> Result<(), Refusal> {
        self.take(Ask::Store {
            request,
            len: data.len() as u64,
        })
    }

    fn load_blob(
        &mut self,
        _conn: u64,
        request: RequestId,
        _tenant: Bytes,
        blob: BlobRef,
    ) -> Result<(), Refusal> {
        self.take(Ask::Load { request, blob })
    }
}

/// The server's half of the connection, as the carrier sees it: everything
/// goes to the [`MemConn`], and what moves is counted.
struct Watch<'a> {
    conn: &'a mut MemConn,
    /// The things that happened: events taken, streams opened and ended,
    /// reads and writes that moved bytes.
    moved: u64,
    /// The bytes written.
    written: u64,
    /// The bytes read.
    read: u64,
}

impl<'a> Watch<'a> {
    fn new(conn: &'a mut MemConn) -> Watch<'a> {
        Watch {
            conn,
            moved: 0,
            written: 0,
            read: 0,
        }
    }
}

impl Connection for Watch<'_> {
    fn info(&self) -> &ConnInfo {
        self.conn.info()
    }

    fn is_multi_stream(&self) -> bool {
        self.conn.is_multi_stream()
    }

    fn in_early_data(&self) -> bool {
        self.conn.in_early_data()
    }

    fn poll_event(&mut self) -> Option<ConnEvent> {
        let event = self.conn.poll_event();
        self.moved += u64::from(event.is_some());
        event
    }

    fn open(&mut self, kind: StreamKind) -> Result<StreamId, StreamError> {
        let opened = self.conn.open(kind);
        self.moved += u64::from(opened.is_ok());
        opened
    }

    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<Read, StreamError> {
        let read = self.conn.read(stream, buf);
        self.moved += u64::from(!matches!(read, Ok(Read::Blocked)));
        if let Ok(Read::Data(n)) = read {
            self.read += n as u64;
        }
        read
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        let written = self.conn.write(stream, data);
        if let Ok(n) = written {
            self.moved += u64::from(n > 0);
            self.written += n as u64;
        }
        written
    }

    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        self.moved += 1;
        self.conn.finish(stream)
    }

    fn reset(&mut self, stream: StreamId, code: u64) {
        self.moved += 1;
        self.conn.reset(stream, code);
    }

    fn stop(&mut self, stream: StreamId, code: u64) {
        self.moved += 1;
        self.conn.stop(stream, code);
    }

    fn close(&mut self, code: u64, reason: &[u8]) {
        self.moved += 1;
        self.conn.close(code, reason);
    }

    fn can_start_tls(&self) -> bool {
        self.conn.can_start_tls()
    }

    fn start_tls(&mut self) -> bool {
        let started = self.conn.start_tls();
        self.moved += u64::from(started);
        started
    }
}

/// The bytes the client has yet to send on a stream: queued at the back,
/// written from the front, as much at a time as the stream takes. What was
/// written is dropped from the front only once it is at least as long as
/// what is left, so that each byte is moved once at most after it is
/// queued, however few bytes each write takes.
#[derive(Debug, Default)]
struct Unsent {
    bytes: Vec<u8>,
    /// Where the bytes not yet written start in `bytes`.
    from: usize,
    /// The bytes queued so far.
    queued: u64,
    /// The bytes moved within `bytes` to make room or to drop what was
    /// written, which must stay within what was queued.
    moved: u64,
}

impl Unsent {
    /// Queues `data` after what is there.
    fn push(&mut self, data: &[u8]) {
        self.bytes.extend_from_slice(data);
        self.queued += data.len() as u64;
    }

    /// What is still to be written, in order.
    fn front(&self) -> &[u8] {
        &self.bytes[self.from..]
    }

    /// Drops the first `n` bytes of [`Unsent::front`], which were written.
    /// The bytes left are moved to the front only when fewer of them are
    /// left than were written since they were last moved, so that each
    /// written byte pays for one moved byte at most.
    fn take(&mut self, n: usize) {
        self.from += n;
        let left = self.bytes.len() - self.from;
        if left == 0 {
            self.clear();
        } else if self.from >= left {
            self.moved += left as u64;
            self.bytes.drain(..self.from);
            self.from = 0;
        }
    }

    /// Drops everything still to be written.
    fn clear(&mut self) {
        self.bytes.clear();
        self.from = 0;
    }

    fn is_empty(&self) -> bool {
        self.from == self.bytes.len()
    }
}

/// What the client has for one stream: what it still has to send, and what
/// it was sent.
#[derive(Debug, Default)]
struct ClientStream {
    unsent: Unsent,
    /// The client is to end the stream once `unsent` has gone.
    fin: bool,
    /// The stream can take no more from the client.
    done: bool,
    received: Vec<u8>,
}

/// The streams of `streams` the client still has something to send on.
fn sending(streams: &BTreeMap<u64, ClientStream>) -> impl Iterator<Item = u64> + '_ {
    streams
        .iter()
        .filter(|(_, s)| !s.unsent.is_empty() && !s.done)
        .map(|(&id, _)| id)
}

/// A carrier's own count of its subscriptions, for a carrier that keeps
/// one: the carrier tells it after everything it does, and the edge holds
/// it against the gateway's ([`Edge::watch_subscriptions`]).
#[derive(Clone, Debug)]
pub struct Tally(Arc<AtomicUsize>);

impl Tally {
    /// Stands for a carrier that does not say.
    const SILENT: usize = usize::MAX;

    /// A tally nothing has been told yet.
    pub fn new() -> Tally {
        Tally(Arc::new(AtomicUsize::new(Tally::SILENT)))
    }

    /// The carrier counts `count` subscriptions. `None` says that its count
    /// does not follow the gateway's just now, as when it has said goodbye
    /// and takes no more replies.
    pub fn tell(&self, count: Option<usize>) {
        self.0
            .store(count.unwrap_or(Tally::SILENT), Ordering::Relaxed);
    }

    fn told(&self) -> Option<usize> {
        let count = self.0.load(Ordering::Relaxed);
        (count != Tally::SILENT).then_some(count)
    }
}

impl Default for Tally {
    fn default() -> Tally {
        Tally::new()
    }
}

/// One connection, from the client's side and the server's.
pub struct Edge {
    name: &'static str,
    gateway: Gateway<Waiting>,
    state: ConnState,
    carrier: Option<Box<dyn Carrier>>,
    server: MemConn,
    client: MemConn,
    budget: Budget,
    bounds: Bounds,
    units: u64,
    now: Nanos,
    reading: bool,
    keep: bool,
    /// The carrier is done and the server has closed the connection.
    closing: bool,
    /// The client has closed the connection, or seen it closed.
    over: bool,
    streams: BTreeMap<u64, ClientStream>,
    /// The times the carrier was driven.
    drives: u64,
    /// The bytes the server wrote.
    sent: u64,
    /// The bytes the server read.
    taken_in: u64,
    /// The most of the budget held at once.
    peak: usize,
    /// The carrier's count of its subscriptions, when the counts are held
    /// to each other.
    tally: Option<Tally>,
    /// What the carrier keeps of the budget once its connection has closed.
    kept: Option<Box<dyn FnOnce() -> usize>>,
    /// The nanoseconds the run allows itself for each drive
    /// ([`Edge::allow_time_per_drive`]).
    time_per_drive: u64,
    /// The streams the client visits on its next turn: those it queued
    /// something on, and those whose sending can go on or has failed; in
    /// no order, and a stream may be in it more than once. A list, not a
    /// set, so that a turn allocates nothing once it has room.
    wake: Vec<u64>,
    /// The streams with something to read: bytes, their end or a reset.
    /// The client reads them on its next turn while it is reading.
    unread: Vec<u64>,
    /// The client's turns so far.
    turns: u64,
    /// The streams the client visited in its turns, once for each turn.
    visits: u64,
}

impl Edge {
    /// A connection to `carrier`, set up as `setup` says, for an input of
    /// `units` bytes. `multi` gives a connection of many streams, as QUIC
    /// has, rather than one byte stream.
    pub fn new(
        name: &'static str,
        carrier: Box<dyn Carrier>,
        setup: &Setup,
        multi: bool,
        bounds: Bounds,
        units: u64,
    ) -> Edge {
        let budget = Budget::new(setup.budget);
        let mut gateway = Gateway::new(Waiting::default(), Checks::new(), setup.limits.clone())
            .with_budget(budget.clone());
        gateway.set_time(0, Timestamp(WALL));
        let (client, server) = if multi {
            MemConn::pair_multi()
        } else {
            MemConn::pair_single()
        };
        client.set_window(setup.window);
        if setup.early {
            client.set_early(true);
        }
        let mut streams = BTreeMap::new();
        if !multi {
            streams.insert(StreamId::SINGLE.0, ClientStream::default());
        }
        Edge {
            name,
            gateway,
            state: ConnState::new(ConnInfo::memory(1)),
            carrier: Some(carrier),
            server,
            client,
            budget,
            bounds,
            units,
            now: 0,
            reading: true,
            keep: false,
            closing: false,
            over: false,
            streams,
            drives: 0,
            sent: 0,
            taken_in: 0,
            peak: 0,
            tally: None,
            kept: None,
            time_per_drive: 0,
            wake: Vec::new(),
            unread: Vec::new(),
            turns: 0,
            visits: 0,
        }
    }

    /// Allows the run `nanos` for each time the carrier is driven, beyond
    /// its target's time limit for the length of its input
    /// ([`crate::work::allow`]), counted when the connection ends.
    ///
    /// Through a window of one byte each byte the server reads or writes
    /// takes a drive, so a few bytes of input that ask for a long block, or
    /// for many answers, make the time follow the drives and not the input.
    /// The drives themselves are held to the input by the bounds: those
    /// that move no byte by [`Bounds::drives`], and the bytes the server
    /// sends by [`Bounds::sent`], each checked as it happens.
    pub fn allow_time_per_drive(&mut self, nanos: u64) {
        self.time_per_drive = nanos;
    }

    /// Holds the counts of subscriptions to each other from here on, each
    /// time the connection comes to rest: what the gateway counts for the
    /// connection against what the backend was told
    /// ([`Waiting::agrees_with`]), and against what the carrier counts,
    /// whenever `tally` holds a count. When the connection has closed, the
    /// backend must be left with no subscription. All of it holds whatever
    /// the client does.
    pub fn watch_subscriptions(&mut self, tally: Tally) {
        self.tally = Some(tally);
    }

    /// Lets the carrier hold, once its connection has closed, what `held`
    /// gives when the run ends: the bytes of the budget it keeps for its
    /// client to come back to, as an MQTT server keeps a session. They must
    /// be back in the budget once the carrier is dropped. `held` is called
    /// once, and dropped before the carrier is.
    pub fn keeps(&mut self, held: Box<dyn FnOnce() -> usize>) {
        self.kept = Some(held);
    }

    /// The subscribes the backend took.
    pub fn subscribes(&self) -> u64 {
        self.gateway.backend().subscribes
    }

    /// Lets the server turn the connection into TLS when its protocol asks
    /// for that, as STARTTLS does.
    pub fn offer_tls(&mut self) {
        self.server.offer_tls();
    }

    /// Makes the connection one that began with TLS.
    pub fn implicit_tls(&mut self) {
        self.server.info_mut().transport = Transport::Tls;
        self.state.info_mut().transport = Transport::Tls;
    }

    /// Keeps what the server sends, for [`Edge::received`].
    pub fn keep_received(&mut self) {
        self.keep = true;
    }

    /// What the server has sent on `stream` so far, if kept.
    pub fn received(&self, stream: StreamId) -> &[u8] {
        self.streams.get(&stream.0).map_or(&[], |s| &s.received[..])
    }

    /// The streams the client knows of: those it opened and those the
    /// server opened.
    pub fn streams(&self) -> Vec<StreamId> {
        self.streams.keys().map(|&id| StreamId(id)).collect()
    }

    /// Whether the connection has ended.
    pub fn is_over(&self) -> bool {
        self.over || self.closing
    }

    /// The time now.
    pub fn now(&self) -> Nanos {
        self.now
    }

    /// The client's own work so far: the streams the connection has had,
    /// the client's turns, and the streams it visited in them.
    pub fn client_work(&self) -> (u64, u64, u64) {
        (self.streams.len() as u64, self.turns, self.visits)
    }

    /// Drives the connection until it comes to rest.
    pub fn start(&mut self) {
        self.settle();
    }

    /// Counts `units` more of input, for work the input asks for that its
    /// length does not show, such as the requests of a flood, each of which
    /// the server answers in full (D472).
    pub fn allow(&mut self, units: u64) {
        self.units = self.units.saturating_add(units);
    }

    /// Sends `data` on `stream`: as much as the stream takes now, and the
    /// rest as it takes more.
    pub fn send(&mut self, stream: StreamId, data: &[u8]) {
        if let Some(s) = self.streams.get_mut(&stream.0)
            && !s.fin
            && !s.done
        {
            s.unsent.push(data);
            self.wake.push(stream.0);
        }
        self.settle();
    }

    /// Ends `stream` once what was sent on it has gone.
    pub fn fin(&mut self, stream: StreamId) {
        if let Some(s) = self.streams.get_mut(&stream.0) {
            s.fin = true;
            self.wake.push(stream.0);
        }
        self.settle();
    }

    /// Opens a stream, if the connection has streams, and returns it.
    pub fn open(&mut self, kind: StreamKind) -> Option<StreamId> {
        let stream = self.client.open(kind).ok()?;
        self.streams.insert(stream.0, ClientStream::default());
        self.settle();
        Some(stream)
    }

    /// Resets `stream`: the client stops sending on it.
    pub fn reset(&mut self, stream: StreamId, code: u64) {
        if let Some(s) = self.streams.get_mut(&stream.0) {
            s.unsent.clear();
            s.done = true;
        }
        self.client.reset(stream, code);
        self.settle();
    }

    /// Stops `stream`: the client reads no more of it.
    pub fn stop(&mut self, stream: StreamId, code: u64) {
        self.client.stop(stream, code);
        self.settle();
    }

    /// Runs one of the steps every target shares, as `op` picks: answers
    /// and pushes from the backend, the clock, the client's reading and
    /// closing, the server's shutdown and the TLS handshake.
    pub fn common(&mut self, op: u8, input: &mut Input<'_>) {
        match op % 10 {
            0 | 1 => self.answer(input),
            2 => self.push(input),
            3 => self.end_subscription(input),
            4 => self.advance(input),
            5 => {
                self.reading = !self.reading;
                self.settle();
            }
            6 => {
                self.gateway.backend_mut().refuse_all(input.bool());
            }
            7 => self.handshake(),
            8 => self.shutdown(),
            _ => self.close(input),
        }
    }

    /// Answers one of the requests waiting, as the input says.
    pub fn answer(&mut self, input: &mut Input<'_>) {
        if let Some(out) = self.gateway.backend_mut().answer(input) {
            self.deliver(out);
        }
    }

    /// Sends something to one of the subscriptions: a push, or that it
    /// lagged, which ends it.
    pub fn push(&mut self, input: &mut Input<'_>) {
        if let Some(out) = self.gateway.backend_mut().push(input) {
            self.deliver(out);
        }
    }

    /// Ends one of the subscriptions from the server's side, as a partition
    /// that moves away does.
    pub fn end_subscription(&mut self, input: &mut Input<'_>) {
        let Some((request, refusal)) = self.gateway.backend_mut().end(input) else {
            return;
        };
        if let Some(out) = self.gateway.ended(&mut self.state, request, refusal) {
            self.hand_over(out);
        }
    }

    /// Hands a reply to the carrier, through the gateway.
    fn deliver(&mut self, mut out: Outbound) {
        if self.gateway.outgoing(&mut self.state, &mut out) {
            self.hand_over(out);
        }
    }

    fn hand_over(&mut self, out: Outbound) {
        let Some(carrier) = self.carrier.as_mut() else {
            return;
        };
        let mut conn = Watch::new(&mut self.server);
        carrier.deliver(
            &mut conn,
            &mut self.gateway.conn(&mut self.state),
            out,
            self.now,
        );
        let (written, read) = (conn.written, conn.read);
        self.count(written, read);
        self.settle();
    }

    /// Counts the bytes the server wrote and read, and checks that it has
    /// not sent more than the input allows as soon as it happens.
    fn count(&mut self, written: u64, read: u64) {
        self.sent += written;
        self.taken_in += read;
        let limit = self.bounds.sent.at(self.units);
        assert!(
            self.sent <= limit,
            "{}: the server sent {} bytes for {} bytes of input, over the limit of {limit}",
            self.name,
            self.sent,
            self.units
        );
    }

    /// Moves the clock on, by anything from a millisecond to ten minutes.
    pub fn advance(&mut self, input: &mut Input<'_>) {
        let b = input.byte();
        let step = Nanos::from(b & 63)
            * match b >> 6 {
                0 => MILLI,
                1 => 100 * MILLI,
                2 => SECOND,
                _ => 10 * SECOND,
            };
        self.now += step.max(MILLI);
        self.gateway.set_time(self.now, Timestamp(WALL + self.now));
        self.settle();
    }

    /// Ends the TLS handshake the server started, or the early data.
    pub fn handshake(&mut self) {
        if self.server.is_starting_tls() {
            self.server.finish_tls();
            self.state.info_mut().transport = Transport::Tls;
        }
        if self.client.in_early_data() {
            self.client.set_early(false);
        }
        self.settle();
    }

    /// Asks the carrier to wind down, as the server does when it drains.
    pub fn shutdown(&mut self) {
        let Some(carrier) = self.carrier.as_mut() else {
            return;
        };
        let mut conn = Watch::new(&mut self.server);
        carrier.shutdown(&mut conn, &mut self.gateway.conn(&mut self.state), self.now);
        let (written, read) = (conn.written, conn.read);
        self.count(written, read);
        self.settle();
    }

    /// The client closes the connection.
    pub fn close(&mut self, input: &mut Input<'_>) {
        let code = u64::from(input.byte());
        self.client.close(code, b"bye");
        self.over = true;
        self.settle();
    }

    /// Drives the connection until it comes to rest.
    fn settle(&mut self) {
        loop {
            let mut busy = self.client_turn();
            busy |= self.drive();
            if !busy {
                break;
            }
        }
        self.check_subscriptions();
    }

    /// Holds the counts of subscriptions to each other, if the target asked
    /// for that: see [`Edge::watch_subscriptions`].
    fn check_subscriptions(&self) {
        let Some(tally) = &self.tally else {
            return;
        };
        let counted = self.state.subscriptions();
        self.gateway.backend().agrees_with(self.name, counted);
        if let Some(carrier) = tally.told() {
            assert_eq!(
                carrier, counted,
                "{}: the carrier counts {carrier} subscriptions and the gateway {counted}",
                self.name
            );
        }
    }

    /// The client sends what it can, and reads what it was sent if it is
    /// reading. Returns whether anything moved.
    ///
    /// It visits the streams it queued something on since its last turn
    /// and those the connection reported, and no other: [`MemConn`] reports
    /// each change that lets a visit do something (bytes, an end or a reset
    /// to read, room to write after a write cut short, a stop, the close).
    /// The one change it does not report is the room the server's TLS
    /// handshake makes, taking whatever is sent and dropping what the server
    /// had not read, so while that is under way every stream with something
    /// to send is visited.
    fn client_turn(&mut self) -> bool {
        let mut moved = false;
        while let Some(event) = self.client.poll_event() {
            match event {
                ConnEvent::Opened { stream, .. } => {
                    self.streams.entry(stream.0).or_default();
                }
                ConnEvent::Readable { stream } | ConnEvent::Reset { stream, .. } => {
                    self.unread.push(stream.0);
                }
                ConnEvent::Writable { stream } | ConnEvent::Stopped { stream, .. } => {
                    self.wake.push(stream.0);
                }
                ConnEvent::Closed { .. } => {
                    self.over = true;
                    // What each stream still had to send fails now.
                    self.wake.extend(sending(&self.streams));
                }
                ConnEvent::Connected => {}
            }
        }
        if self.server.is_starting_tls() {
            self.wake.extend(sending(&self.streams));
        }
        if self.reading {
            self.wake.append(&mut self.unread);
        }
        // Each stream once, in the order of `streams`; the list keeps its
        // room for the next turn.
        let mut wake = std::mem::take(&mut self.wake);
        wake.sort_unstable();
        wake.dedup();
        let mut buf = [0u8; 4096];
        self.turns += 1;
        for &id in &wake {
            let Some(s) = self.streams.get_mut(&id) else {
                continue;
            };
            self.visits += 1;
            let stream = StreamId(id);
            if !s.unsent.is_empty() && !s.done {
                match self.client.write(stream, s.unsent.front()) {
                    Ok(n) => {
                        moved |= n > 0;
                        s.unsent.take(n);
                        assert!(
                            s.unsent.moved <= s.unsent.queued,
                            "{}: the client moved {} bytes to send {}: its own work must grow \
                             with the input",
                            self.name,
                            s.unsent.moved,
                            s.unsent.queued
                        );
                    }
                    Err(_) => {
                        s.unsent.clear();
                        s.done = true;
                    }
                }
            }
            if s.fin && s.unsent.is_empty() && !s.done {
                s.done = true;
                moved = true;
                let _ = self.client.finish(stream);
            }
            while self.reading {
                match self.client.read(stream, &mut buf) {
                    Ok(Read::Data(n)) => {
                        moved = true;
                        if self.keep {
                            s.received.extend_from_slice(&buf[..n]);
                        }
                    }
                    _ => break,
                }
            }
        }
        wake.clear();
        self.wake = wake;
        moved
    }

    /// Drives the carrier once. Returns whether anything moved, or a timer
    /// of the carrier is due.
    fn drive(&mut self) -> bool {
        let Some(carrier) = self.carrier.as_mut() else {
            return false;
        };
        let taken = self.gateway.backend().taken;
        let mut conn = Watch::new(&mut self.server);
        carrier.drive(&mut conn, &mut self.gateway.conn(&mut self.state), self.now);
        let moved = conn.moved;
        let (written, read) = (conn.written, conn.read);
        let done = carrier.is_done();
        let due = carrier.next_timeout().is_some_and(|at| at <= self.now);
        self.drives += 1;
        self.count(written, read);
        self.peak = self.peak.max(self.budget.used());
        // A drive that moves bytes is progress, however few it moves: with
        // a window of one byte, every byte takes a drive. The drives that
        // move none are what is bounded by the input.
        let moved_bytes = self.sent + self.taken_in;
        let limit = self
            .bounds
            .drives
            .at(self.units)
            .saturating_add(moved_bytes);
        assert!(
            self.drives <= limit,
            "{}: the connection does not come to rest: {} drives that moved {moved_bytes} \
             bytes, for {} bytes of input",
            self.name,
            self.drives,
            self.units
        );
        if done && !self.closing {
            self.closing = true;
            self.server.close(0, b"");
        }
        moved > 0 || due || self.gateway.backend().taken != taken
    }

    /// Ends the run: the client closes the connection if it is still open,
    /// and everything the carrier held must go back: at once, but for what
    /// it keeps ([`Edge::keeps`]), and all of it once the carrier is dropped.
    /// Returns what the server sent on the connection's one stream, if that
    /// was kept.
    pub fn finish(mut self) -> Vec<u8> {
        if !self.is_over() {
            self.client.close(0, b"");
            self.over = true;
        }
        self.reading = true;
        self.settle();
        let carrier = self
            .carrier
            .take()
            .expect("the carrier is there until the end");
        assert!(
            carrier.is_done(),
            "{}: the carrier is not done after the connection closed",
            self.name
        );
        // The gateway gives back what the connection's subscriptions held,
        // which leaves what the carrier holds.
        self.gateway.closed(&mut self.state);
        if self.tally.is_some() {
            let left = self.gateway.backend().left();
            assert_eq!(
                left, 0,
                "{}: the backend is left with {left} subscriptions after the connection closed",
                self.name
            );
        }
        let kept = self.kept.take().map_or(0, |held| held());
        assert_eq!(
            self.budget.used(),
            kept,
            "{}: the carrier holds bytes of the budget after the connection closed, \
             besides the {kept} it keeps for its client",
            self.name
        );
        drop(carrier);
        assert_eq!(
            self.budget.used(),
            0,
            "{}: bytes of the budget are held after the connection was dropped",
            self.name
        );
        crate::work::allow(self.time_per_drive.saturating_mul(self.drives));
        note(self.name, self.peak as u64, self.units);
        let idle = self.drives.saturating_sub(self.sent + self.taken_in);
        note("idle drives", idle, self.units);
        note("bytes sent", self.sent, self.units);
        self.streams
            .remove(&StreamId::SINGLE.0)
            .map(|s| s.received)
            .unwrap_or_default()
    }
}

/// A body for a reply.
fn body(input: &mut Input<'_>) -> Bytes {
    Bytes::copy_from_slice(input.piece())
}

/// A position in partition 0, the only one there is.
fn position(input: &mut Input<'_>) -> Position {
    Position {
        partition: 0,
        lsn: Lsn(u64::from(input.u16())),
    }
}

/// Writes, for a seed, the steps by which [`Edge::common`] answers the
/// first request waiting: `kind` is the kind of message it was, or `None`
/// for a blob, to store when `body` is empty and to load otherwise.
pub fn write_answer(script: &mut Script, kind: Option<Kind>, body: &[u8]) {
    script.byte(0).byte(0).byte(0);
    match kind {
        Some(Kind::Command) => {
            script.byte(0).u16(7).piece(body);
        }
        Some(Kind::Query) => {
            script.u16(7).piece(body);
        }
        Some(Kind::Subscribe) => {
            script.u16(7);
        }
        Some(Kind::Signal | Kind::Unsubscribe) => {}
        Some(Kind::WaitDurable | Kind::Boundaries) => unreachable!("never sent here"),
        Some(_) => unreachable!("never sent here"),
        None if body.is_empty() => {
            script.u64(0x1111);
        }
        None => {
            script.piece(body);
        }
    }
}

/// Writes, for a seed, the steps by which [`Edge::common`] pushes `body` to
/// the first subscription.
pub fn write_push(script: &mut Script, body: &[u8]) {
    script.byte(2).byte(0).byte(0).u16(9).piece(body);
}

/// Writes, for a seed, the steps by which [`Edge::common`] moves the clock
/// on by `seconds`, up to 63.
pub fn write_advance(script: &mut Script, seconds: u8) {
    script.byte(4).byte(0x80 | (seconds & 63));
}

#[cfg(test)]
mod tests {
    use super::Unsent;

    /// Bytes written a few at a time, as a window of one byte or a slow
    /// reader takes them, while more are queued: each comes out once and in
    /// order, and making room moves no more bytes than were queued. Writing
    /// one byte at a time used to move all the rest each time, which made a
    /// block of 481,082 bytes through a window of one byte move 115.6 GB.
    #[test]
    fn the_client_moves_each_unsent_byte_at_most_once_more() {
        let mut unsent = Unsent::default();
        let mut next = 0u32;
        let mut expect = 0u32;
        for round in 0..64u32 {
            let chunk: Vec<u8> = (0..1024).map(|i| (next + i) as u8).collect();
            next += 1024;
            unsent.push(&chunk);
            let writes = if round % 2 == 0 { 600 } else { 1500 };
            for i in 0..writes {
                if unsent.is_empty() {
                    break;
                }
                let n = (1 + i % 3).min(unsent.front().len());
                for &b in &unsent.front()[..n] {
                    assert_eq!(b, expect as u8, "a byte out of order");
                    expect += 1;
                }
                unsent.take(n);
                assert!(
                    unsent.moved <= unsent.queued,
                    "{} bytes moved for {} queued",
                    unsent.moved,
                    unsent.queued
                );
            }
        }
        while !unsent.is_empty() {
            let n = unsent.front().len().min(7);
            expect += n as u32;
            unsent.take(n);
        }
        assert_eq!(expect, next, "every byte queued is written");
        assert!(unsent.moved <= unsent.queued);
    }
}
