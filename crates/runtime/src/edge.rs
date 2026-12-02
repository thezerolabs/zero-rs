//! Edge ports: how I/O threads talk to the partition cores.
//!
//! An edge is a thread that owns connections: in the server, one per network
//! core. It hands requests to partitions through its port and gets every
//! outcome back through the same port, on one queue that the partitions
//! write and only the edge reads.
//!
//! # Why an answer is never lost
//!
//! A partition core must never wait for an edge, so the queue towards the
//! edge is bounded and written without blocking. Half of it is kept for
//! answers. A port accepts a new request only while it has fewer answers
//! outstanding than that half, and every request gets exactly one answer, so
//! an answer always finds room.
//!
//! The other half carries what a subscription produces. When it is full, an
//! item for a subscriber is not queued: the subscription is ended and the
//! subscriber is told it lagged. Those notices, which are bounded by the
//! number of subscriptions, go to a small side list when the queue has no
//! room for them.
//!
//! # Why a wake is never lost
//!
//! A partition with nothing to do sleeps. It says so, makes a fence and
//! looks at its queue once more before it does. A sender that queues a
//! request has to make a fence and then look at whether the partition
//! sleeps, waking it if so: of two threads that each write and then read
//! behind a fence, at least one sees what the other wrote, so either the
//! partition sees the request or the sender sees it sleep.
//!
//! The fence costs as much as queueing the request, so a port does not make
//! one for every request. It queues each at once and notes the partition,
//! and when the port is flushed it makes one fence and looks at each
//! partition it noted. The partition may fall asleep in between, which is
//! why it is looked at after the fence; until then the request waits, and
//! no longer. A port is flushed by [`EdgePort::flush`], by a poll that finds
//! nothing waiting, by [`EdgePort::sleep`] and when it is dropped, so an
//! edge that flushes at the end of each turn of its loop wakes each
//! partition once a turn at most, and never waits with a request that has
//! not been looked at (D265).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering, fence};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use zr_base::{SmallBytes, mpsc};
use zr_core::{App, BlobRef, IdemKey, Lsn, PartitionId, Refusal, RefusalCode};
use zr_engine::Outcome;

use crate::blob::{BlobJob, LoadTo, StoreTo};
use crate::request::{Request, Token};
use crate::shared::Shared;

/// Wakes an edge that is asleep in its poller. Called from other threads.
pub trait Notify: Send + Sync + 'static {
    /// Makes the edge's wait return soon. May be called when the edge is not
    /// waiting; that must be harmless.
    fn notify(&self);
}

impl<F: Fn() + Send + Sync + 'static> Notify for F {
    fn notify(&self) {
        self()
    }
}

/// Something for an edge: the outcome of one of its requests, or an item or
/// notice for one of its subscriptions.
pub enum EdgeEvent<A: App> {
    /// From a partition.
    Outcome {
        /// The connection the request came in on.
        conn: u64,
        /// The request, as the connection named it.
        request: u64,
        /// What happened.
        outcome: Outcome<A>,
    },
    /// The answer to [`EdgePort::store_blob`].
    BlobStored {
        /// The connection.
        conn: u64,
        /// The request.
        request: u64,
        /// The name of the stored blob.
        result: Result<BlobRef, Refusal>,
    },
    /// The answer to [`EdgePort::load_blob`].
    Blob {
        /// The connection.
        conn: u64,
        /// The request.
        request: u64,
        /// The blob's content.
        result: Result<(BlobRef, Bytes), Refusal>,
    },
}

impl<A: App> EdgeEvent<A> {
    /// Whether this is the one answer to a request, as opposed to an item or
    /// a notice for a subscription.
    pub fn is_answer(&self) -> bool {
        match self {
            EdgeEvent::Outcome { outcome, .. } => outcome.is_answer(),
            EdgeEvent::BlobStored { .. } | EdgeEvent::Blob { .. } => true,
        }
    }

    /// The connection and request this is for.
    pub fn target(&self) -> (u64, u64) {
        match self {
            EdgeEvent::Outcome { conn, request, .. }
            | EdgeEvent::BlobStored { conn, request, .. }
            | EdgeEvent::Blob { conn, request, .. } => (*conn, *request),
        }
    }
}

/// The part of a port that other threads write to.
pub(crate) struct EdgeShared<A: App> {
    tx: mpsc::Sender<EdgeEvent<A>>,
    spilled: Mutex<VecDeque<EdgeEvent<A>>>,
    has_spilled: AtomicBool,
    sleeping: AtomicBool,
    pub(crate) closed: AtomicBool,
    notify: Box<dyn Notify>,
    /// Items for subscribers are queued only while fewer than this many
    /// events are waiting.
    item_limit: usize,
}

impl<A: App> EdgeShared<A> {
    /// Queues an answer. There is always room; if there is not, something is
    /// wrong with the accounting, and the answer goes to the side list
    /// rather than being lost.
    pub(crate) fn answer(&self, event: EdgeEvent<A>) {
        if let Err(event) = self.tx.push(event) {
            self.spill(event);
        }
    }

    /// Queues a notice that a subscription is over.
    pub(crate) fn notice(&self, event: EdgeEvent<A>) {
        if self.tx.len() >= self.item_limit {
            return self.spill(event);
        }
        if let Err(event) = self.tx.push(event) {
            self.spill(event);
        }
    }

    /// Queues an item for a subscriber, or hands it back if the edge is not
    /// keeping up.
    pub(crate) fn item(&self, event: EdgeEvent<A>) -> Result<(), EdgeEvent<A>> {
        if self.tx.len() >= self.item_limit {
            return Err(event);
        }
        self.tx.push(event)
    }

    /// Queues an item a subscription catches up on, or hands it back to be
    /// offered again later. It takes no more than half the room items have,
    /// so that live items still find room, and it waits while anything is
    /// on the side list: what is there was queued before it and has to come
    /// out first (D274).
    pub(crate) fn early_item(&self, event: EdgeEvent<A>) -> Result<(), EdgeEvent<A>> {
        if self.has_spilled.load(Ordering::SeqCst) || self.tx.len() >= (self.item_limit / 2).max(1)
        {
            return Err(event);
        }
        self.tx.push(event)
    }

    pub(crate) fn spill(&self, event: EdgeEvent<A>) {
        let mut spilled = self
            .spilled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        spilled.push_back(event);
        self.has_spilled.store(true, Ordering::SeqCst);
    }

    /// Wakes the edge if it is asleep. Call after queueing.
    pub(crate) fn wake(&self) {
        // The edge sets `sleeping` and then looks at the queue; this side
        // queues and then looks at `sleeping`. The fence makes sure that at
        // least one of the two sees the other.
        fence(Ordering::SeqCst);
        if self.sleeping.load(Ordering::Relaxed) && self.sleeping.swap(false, Ordering::SeqCst) {
            self.notify.notify();
        }
    }
}

/// Who a command or query is from and which key it is for.
///
/// Each part of up to [`SmallBytes::MAX_INLINE`] bytes is carried without
/// an allocation (D248).
#[derive(Clone, Debug, Default)]
pub struct Origin {
    /// The routing key.
    pub key: SmallBytes,
    /// Who sent it. Empty when unknown.
    pub principal: SmallBytes,
    /// The tenant. Empty when unknown.
    pub tenant: SmallBytes,
}

impl Origin {
    /// An origin known only by the routing key.
    pub fn key(key: impl Into<SmallBytes>) -> Origin {
        Origin {
            key: key.into(),
            principal: SmallBytes::new(),
            tenant: SmallBytes::new(),
        }
    }
}

/// One edge's connection to the runtime. Owned by the edge's thread.
///
/// Every request names the connection it came from and the request id the
/// connection gave it; the outcome comes back from [`EdgePort::poll`] with
/// the same two numbers. Connection ids must never be reused within one
/// port.
///
/// A request that returns `Err` was not queued and nothing will come back
/// for it.
///
/// A request that is queued wakes its partition when the port is next
/// flushed, which a poll that finds nothing waiting does too: see
/// [`EdgePort::flush`].
pub struct EdgePort<A: App> {
    id: u32,
    shared: Arc<Shared<A>>,
    me: Arc<EdgeShared<A>>,
    rx: mpsc::Receiver<EdgeEvent<A>>,
    outstanding: usize,
    limit: usize,
    /// Drops that found their partition's queue full, oldest first. They
    /// are sent again whenever `poll` finds nothing waiting.
    undropped: VecDeque<(PartitionId, Request<A>)>,
    /// The partitions sent to since the port was last flushed, each once.
    touched: Vec<PartitionId>,
    /// Whether each partition is in `touched`.
    in_touched: Box<[bool]>,
}

impl<A: App> EdgePort<A> {
    pub(crate) fn new(
        id: u32,
        shared: Arc<Shared<A>>,
        notify: Box<dyn Notify>,
    ) -> (EdgePort<A>, Arc<EdgeShared<A>>) {
        let (tx, rx) = mpsc::channel(shared.cfg.edge_queue);
        let capacity = tx.capacity();
        let limit = capacity / 2;
        // Several partitions and follower threads may look at the length at
        // once and each add an item, so leave them room to overshoot without
        // touching the half that is kept for answers.
        let parts = shared.parts.len();
        let slack = parts + shared.follower_threads + 1;
        let me = Arc::new(EdgeShared {
            tx,
            spilled: Mutex::new(VecDeque::new()),
            has_spilled: AtomicBool::new(false),
            sleeping: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            notify,
            item_limit: (capacity - limit).saturating_sub(slack).max(1),
        });
        (
            EdgePort {
                id,
                shared,
                me: me.clone(),
                rx,
                outstanding: 0,
                limit,
                undropped: VecDeque::new(),
                touched: Vec::with_capacity(parts),
                in_touched: vec![false; parts].into_boxed_slice(),
            },
            me,
        )
    }

    /// This port's number.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// The application, for decoding requests and encoding outcomes on the
    /// edge's own thread.
    pub fn app(&self) -> &Arc<A> {
        &self.shared.app
    }

    /// The number of partitions.
    pub fn partitions(&self) -> u32 {
        self.shared.parts.len() as u32
    }

    /// The partition that owns `key`.
    pub fn partition_of(&self, key: &[u8]) -> PartitionId {
        self.shared.partition_of(key)
    }

    /// How many requests are waiting for their answer.
    pub fn outstanding(&self) -> usize {
        self.outstanding
    }

    /// The most requests that may wait for their answer at once.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Whether a partition has stopped.
    pub fn is_stopped(&self, partition: PartitionId) -> bool {
        self.shared.parts[partition as usize]
            .stopped
            .load(Ordering::Relaxed)
    }

    fn room(&self) -> Result<(), Refusal> {
        if self.outstanding >= self.limit {
            return Err(Refusal::overloaded(self.shared.cfg.engine.retry_after_ms));
        }
        Ok(())
    }

    fn token(&self, conn: u64, request: u64) -> Token<A> {
        Token::Edge {
            edge: self.id,
            conn,
            request,
        }
    }

    fn send(&mut self, partition: PartitionId, request: Request<A>) -> Result<(), Refusal> {
        match self.shared.enqueue(partition, request) {
            Ok(()) => {
                self.touch(partition);
                self.outstanding += 1;
                Ok(())
            }
            Err((_, refusal)) => Err(refusal),
        }
    }

    /// Notes that `partition` has been sent a request that it has to be
    /// woken for when the port is flushed.
    fn touch(&mut self, partition: PartitionId) {
        let noted = &mut self.in_touched[partition as usize];
        if !*noted {
            *noted = true;
            self.touched.push(partition);
        }
    }

    /// Wakes each partition that this port has sent a request to since it
    /// was last flushed, if it sleeps: one fence for all of the requests,
    /// then a look at each of those partitions.
    ///
    /// A request is queued when it is sent, and a partition that is awake
    /// takes it on its own, but one that sleeps is woken only here. The port
    /// flushes itself when [`poll`](Self::poll) finds nothing waiting, in
    /// [`sleep`](Self::sleep), and when it is dropped. An edge calls this at
    /// the end of each turn of its loop, so that requests do not wait while
    /// it works on, and before it waits for anything but its port (D265).
    pub fn flush(&mut self) {
        if self.touched.is_empty() {
            return;
        }
        // Pairs with the fence a partition makes between saying that it
        // sleeps and looking at its queue: either it sees the requests, or
        // this sees that it sleeps.
        fence(Ordering::SeqCst);
        for partition in self.touched.drain(..) {
            self.in_touched[partition as usize] = false;
            self.shared.parts[partition as usize].wake_if_sleeping();
        }
    }

    /// Offers a command to the partition that owns its key.
    pub fn command(
        &mut self,
        conn: u64,
        request: u64,
        from: Origin,
        idem: Option<IdemKey>,
        command: A::Command,
    ) -> Result<(), Refusal> {
        self.room()?;
        let to = self.token(conn, request);
        let Origin {
            key,
            principal,
            tenant,
        } = from;
        let partition = self.shared.partition_of(&key);
        let message = Request::Command {
            to,
            key,
            principal,
            tenant,
            idem,
            command,
        };
        self.send(partition, message)
    }

    /// Offers a query. With `after`, it is refused unless the partition has
    /// reached that position.
    pub fn query(
        &mut self,
        conn: u64,
        request: u64,
        from: Origin,
        after: Option<Lsn>,
        query: A::Query,
    ) -> Result<(), Refusal> {
        self.room()?;
        let to = self.token(conn, request);
        let Origin {
            key,
            principal,
            tenant,
        } = from;
        let partition = self.shared.partition_of(&key);
        let message = Request::Query {
            to,
            key,
            principal,
            tenant,
            after,
            query,
        };
        self.send(partition, message)
    }

    /// Passes `payload` on to the subscribers of `key`.
    pub fn signal(
        &mut self,
        conn: u64,
        request: u64,
        key: impl Into<SmallBytes>,
        payload: Bytes,
    ) -> Result<(), Refusal> {
        self.room()?;
        let to = self.token(conn, request);
        let key = key.into();
        let partition = self.shared.partition_of(&key);
        self.send(partition, Request::Signal { to, key, payload })
    }

    /// Subscribes the request to `key`. Items and notices for it come back
    /// under the same connection and request.
    pub fn subscribe(
        &mut self,
        conn: u64,
        request: u64,
        key: impl Into<SmallBytes>,
    ) -> Result<(), Refusal> {
        self.room()?;
        let to = self.token(conn, request);
        let key = key.into();
        let partition = self.shared.partition_of(&key);
        self.send(
            partition,
            Request::Subscribe {
                to,
                key,
                after: None,
            },
        )
    }

    /// Subscribes the request to `key` from after `after`, a position of
    /// the key's partition: the items published for the key since come
    /// first, read from the log, then the live ones, under the same
    /// connection and request. See
    /// [`Handle::subscribe_after`](crate::Handle::subscribe_after).
    pub fn subscribe_after(
        &mut self,
        conn: u64,
        request: u64,
        key: impl Into<SmallBytes>,
        after: Lsn,
    ) -> Result<(), Refusal> {
        self.room()?;
        let to = self.token(conn, request);
        let key = key.into();
        let partition = self.shared.partition_of(&key);
        self.send(
            partition,
            Request::Subscribe {
                to,
                key,
                after: Some(after),
            },
        )
    }

    /// Ends the subscription that was made with this connection, request and
    /// key. Answered with `Unsubscribed`.
    pub fn unsubscribe(
        &mut self,
        conn: u64,
        request: u64,
        key: impl Into<SmallBytes>,
    ) -> Result<(), Refusal> {
        self.room()?;
        let to = self.token(conn, request);
        let key = key.into();
        let partition = self.shared.partition_of(&key);
        self.send(partition, Request::Unsubscribe { to, key })
    }

    /// Ends a subscription without an answer, for a connection that is gone.
    ///
    /// If the partition's queue is full, the port keeps the drop and sends
    /// it again each time [`EdgePort::poll`] finds nothing waiting, until
    /// the partition takes it; [`EdgePort::undropped`] counts those kept.
    /// Returns whether it was sent at once.
    pub fn drop_subscription(
        &mut self,
        conn: u64,
        request: u64,
        key: impl Into<SmallBytes>,
    ) -> bool {
        let to = self.token(conn, request);
        let key = key.into();
        let partition = self.shared.partition_of(&key);
        self.send_drop(partition, Request::Drop { to, key })
    }

    /// How many drops are waiting for room in their partition's queue. While
    /// there are any, poll again soon even if nothing arrives.
    pub fn undropped(&self) -> usize {
        self.undropped.len()
    }

    /// Sends a drop, or keeps it if the queue is full. A drop for a
    /// partition whose queue has closed is let go, since the partition and
    /// its subscriptions are going away.
    fn send_drop(&mut self, partition: PartitionId, request: Request<A>) -> bool {
        match self.shared.enqueue(partition, request) {
            Ok(()) => {
                self.touch(partition);
                true
            }
            Err((request, _)) => {
                if !self.shared.parts[partition as usize].tx.is_closed() {
                    self.undropped.push_back((partition, request));
                }
                false
            }
        }
    }

    /// Sends again each drop that found its queue full.
    fn send_undropped(&mut self) {
        for _ in 0..self.undropped.len() {
            let Some((partition, request)) = self.undropped.pop_front() else {
                break;
            };
            self.send_drop(partition, request);
        }
    }

    /// Stores `data` as a blob for no tenant in particular, as
    /// [`EdgePort::store_blob_for`] does with an empty tenant.
    pub fn store_blob(&mut self, conn: u64, request: u64, data: Bytes) -> Result<(), Refusal> {
        self.store_blob_for(conn, request, Bytes::new(), data)
    }

    /// Stores `data` as a blob for `tenant`, the tenant the gateway's
    /// checks gave the request. A store that keeps blobs apart by tenant
    /// names it in the tenant's space. Answered with
    /// [`EdgeEvent::BlobStored`].
    pub fn store_blob_for(
        &mut self,
        conn: u64,
        request: u64,
        tenant: Bytes,
        data: Bytes,
    ) -> Result<(), Refusal> {
        self.room()?;
        let to = StoreTo::Edge {
            edge: self.id,
            conn,
            request,
        };
        self.shared
            .blob(BlobJob::Store { to, tenant, data })
            .map_err(|(_, refusal)| refusal)?;
        self.outstanding += 1;
        Ok(())
    }

    /// Loads a blob for no tenant in particular, as
    /// [`EdgePort::load_blob_for`] does with an empty tenant.
    pub fn load_blob(&mut self, conn: u64, request: u64, blob: BlobRef) -> Result<(), Refusal> {
        self.load_blob_for(conn, request, Bytes::new(), blob)
    }

    /// Loads a blob for `tenant`. A store that keeps blobs apart by tenant
    /// answers another tenant's blob as it answers one that does not
    /// exist. Answered with [`EdgeEvent::Blob`].
    pub fn load_blob_for(
        &mut self,
        conn: u64,
        request: u64,
        tenant: Bytes,
        blob: BlobRef,
    ) -> Result<(), Refusal> {
        self.room()?;
        let to = LoadTo::Edge {
            edge: self.id,
            conn,
            request,
        };
        self.shared
            .blob(BlobJob::Load { to, tenant, blob })
            .map_err(|(_, refusal)| refusal)?;
        self.outstanding += 1;
        Ok(())
    }

    /// The next event, if one is waiting. When none is, the drops that
    /// found their queue full are sent again and the port is flushed: a
    /// caller that polls until its answers come wakes the partitions it
    /// sent to.
    pub fn poll(&mut self) -> Option<EdgeEvent<A>> {
        let event = self.next_event();
        if event.is_none() {
            if !self.undropped.is_empty() {
                self.send_undropped();
            }
            self.flush();
        }
        event
    }

    fn next_event(&mut self) -> Option<EdgeEvent<A>> {
        let event = match self.rx.pop() {
            Some(event) => event,
            None => {
                if !self.me.has_spilled.load(Ordering::SeqCst) {
                    return None;
                }
                let mut spilled = self
                    .me
                    .spilled
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let event = spilled.pop_front();
                if spilled.is_empty() {
                    self.me.has_spilled.store(false, Ordering::SeqCst);
                }
                event?
            }
        };
        if event.is_answer() {
            self.outstanding = self.outstanding.saturating_sub(1);
        }
        Some(event)
    }

    /// Says that the edge is about to sleep in its poller, after flushing
    /// the port.
    ///
    /// Returns false if something arrived in the meantime, in which case the
    /// edge must not sleep. After a `true`, a partition that queues
    /// something calls the port's [`Notify`]. Call [`EdgePort::awake`] after
    /// the sleep.
    pub fn sleep(&mut self) -> bool {
        self.flush();
        self.me.sleeping.store(true, Ordering::SeqCst);
        // Pairs with the fence in `EdgeShared::wake`.
        fence(Ordering::SeqCst);
        if !self.rx.is_empty() || self.me.has_spilled.load(Ordering::SeqCst) {
            self.me.sleeping.store(false, Ordering::SeqCst);
            return false;
        }
        true
    }

    /// Says that the edge is running again.
    pub fn awake(&self) {
        self.me.sleeping.store(false, Ordering::SeqCst);
    }
}

impl<A: App> Drop for EdgePort<A> {
    fn drop(&mut self) {
        // What was sent last is carried out, though nobody takes the answer.
        self.flush();
        self.me.closed.store(true, Ordering::SeqCst);
    }
}

pub(crate) fn no_blobs() -> Refusal {
    Refusal::new(RefusalCode::Unsupported, "no blob store is configured")
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use zr_core::{App, ApplyCtx, CodecError, DecideCtx, PartitionId, QueryCtx, RefusalCode};
    use zr_io::{Faults, SimClock, SimDisk};

    use super::{EdgeEvent, EdgePort, Origin};
    use crate::{DirStorage, Runtime};

    /// Far longer than anything here takes when it works.
    const LONG: Duration = Duration::from_secs(20);

    /// The command [`Held`] waits with until its gate is opened.
    const WAIT: u64 = 99;

    /// Holds up whoever waits at it until it is opened, and counts them.
    #[derive(Default)]
    struct Gate {
        open: Mutex<bool>,
        opened: Condvar,
        waiting: AtomicUsize,
    }

    impl Gate {
        fn wait(&self) {
            self.waiting.fetch_add(1, Ordering::SeqCst);
            let deadline = Instant::now() + LONG;
            let mut open = self.open.lock().unwrap();
            while !*open && Instant::now() < deadline {
                open = self.opened.wait_timeout(open, LONG).unwrap().0;
            }
        }

        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.opened.notify_all();
        }
    }

    /// An application that adds up what it is sent, and holds its
    /// partition's thread on the command [`WAIT`] until its gate opens.
    struct Held {
        gate: Arc<Gate>,
    }

    impl App for Held {
        type Command = u64;
        type Query = ();
        type Fact = u64;
        type Reply = u64;
        type Answer = u64;
        type Rejection = ();
        type State = u64;

        fn init(&self, _partition: PartitionId) -> u64 {
            0
        }

        fn decide(
            &self,
            state: &u64,
            command: &u64,
            _ctx: &DecideCtx<'_>,
            facts: &mut Vec<u64>,
        ) -> Result<u64, ()> {
            if *command == WAIT {
                self.gate.wait();
            }
            facts.push(*command);
            Ok(state + command)
        }

        fn apply(&self, state: &mut u64, fact: &u64, _ctx: &mut ApplyCtx<'_>) {
            *state += fact;
        }

        fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
            *state
        }

        fn encode_fact(&self, fact: &u64, out: &mut Vec<u8>) {
            out.extend_from_slice(&fact.to_le_bytes());
        }

        fn decode_fact(&self, bytes: &[u8]) -> Result<u64, CodecError> {
            bytes
                .try_into()
                .map(u64::from_le_bytes)
                .map_err(|_| CodecError::new("not eight bytes"))
        }

        fn encode_reply(&self, reply: &u64, out: &mut Vec<u8>) {
            out.extend_from_slice(&reply.to_le_bytes());
        }

        fn decode_reply(&self, bytes: &[u8]) -> Result<u64, CodecError> {
            self.decode_fact(bytes)
        }
    }

    /// A runtime of one partition on a disk in memory whose writes take no
    /// time, that takes one request a turn, so that what is sent while its
    /// thread is held up stays in its queue.
    fn held(gate: &Arc<Gate>) -> Runtime<Held> {
        let disk = SimDisk::new(1, SimClock::new(0));
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        Runtime::builder(Held { gate: gate.clone() })
            .partitions(1)
            .configure(|cfg| cfg.intake_burst = 1)
            .storage(DirStorage::new(disk.dir("data")))
            .start()
            .unwrap()
    }

    fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + LONG;
        while !ready() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Polls `port` until it has nothing outstanding, and returns how many
    /// answers came.
    fn drain(port: &mut EdgePort<Held>) -> usize {
        let mut answers = 0;
        let deadline = Instant::now() + LONG;
        while port.outstanding() > 0 {
            match port.poll() {
                Some(event @ EdgeEvent::Outcome { .. }) => {
                    answers += usize::from(event.is_answer())
                }
                Some(_) => panic!("no blob was asked for"),
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "{} requests were never answered",
                        port.outstanding()
                    );
                    std::thread::sleep(Duration::from_micros(200));
                }
            }
        }
        answers
    }

    /// Sends commands on `port` for connection `conn` from request `from`
    /// on, until one is refused, and then as many again nine times over:
    /// ten times what the partition took. Returns how many were taken and
    /// how many refused, and checks that every refusal is `Overloaded`.
    fn flood(port: &mut EdgePort<Held>, conn: u64, from: u64) -> (usize, usize) {
        let (mut taken, mut refused) = (0, 0);
        let mut request = from;
        loop {
            match port.command(conn, request, Origin::key("a"), None, 1) {
                Ok(()) => taken += 1,
                Err(refusal) => {
                    assert_eq!(refusal.code, RefusalCode::Overloaded, "{refusal:?}");
                    refused += 1;
                    break;
                }
            }
            request += 1;
        }
        for _ in 0..9 * taken.max(1) {
            request += 1;
            match port.command(conn, request, Origin::key("a"), None, 1) {
                Ok(()) => taken += 1,
                Err(refusal) => {
                    assert_eq!(refusal.code, RefusalCode::Overloaded, "{refusal:?}");
                    refused += 1;
                }
            }
        }
        (taken, refused)
    }

    #[test]
    fn a_second_edge_still_gets_into_a_partition_that_a_first_edge_floods() {
        let gate = Arc::new(Gate::default());
        let runtime = held(&gate);
        let mut first = runtime.edge(|| {}).unwrap();
        let mut second = runtime.edge(|| {}).unwrap();
        // The partition's thread is held up in its first command, so what
        // follows stays in its queue.
        first.command(1, 0, Origin::key("a"), None, WAIT).unwrap();
        first.flush();
        wait_for("the partition to take the first command", || {
            gate.waiting.load(Ordering::SeqCst) == 1
        });
        let (taken, refused) = flood(&mut first, 1, 1);
        assert!(
            refused > 9 * taken / 10,
            "the first edge was not refused: {taken} taken, {refused} refused"
        );

        // The second edge sends what an edge that keeps to its share sends.
        let mut overloaded = 0;
        for request in 0..1_000 {
            if let Err(refusal) = second.command(2, request, Origin::key("a"), None, 1) {
                assert_eq!(refusal.code, RefusalCode::Overloaded, "{refusal:?}");
                overloaded += 1;
            }
        }
        second.flush();
        assert_eq!(
            overloaded, 0,
            "the first edge took {taken} places in the partition's queue, and 1000 commands of a second edge were refused {overloaded} times"
        );

        gate.open();
        assert_eq!(drain(&mut first), taken + 1);
        assert_eq!(drain(&mut second), 1_000);
    }
}
