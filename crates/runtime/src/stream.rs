//! A subscription held by a thread of the embedding program.
//!
//! The items wait in the stream under its mutex. Whether one has been queued
//! since the subscriber last looked, and whether the subscriber sleeps, is
//! the stream's [`WaitCell`]: an item that nobody sleeps on is queued without
//! a system call, and only a subscriber that registered before it slept is
//! woken (DX12003).

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use zr_base::{SmallBytes, WaitCell, Waiter};
use zr_core::{App, Follow, Mark, PartitionId, Refusal, RefusalCode};
use zr_engine::{Delivery, Outcome};

use crate::request::{Request, Token};
use crate::shared::Shared;
use crate::slot::wake;

struct State<A: App> {
    items: VecDeque<Outcome<A>>,
    /// The last item has been queued. Nothing more will be.
    ended: bool,
}

/// The buffer between a partition core and one subscriber.
pub(crate) struct Stream<A: App> {
    state: Mutex<State<A>>,
    /// Signalled when an item is queued, and holds the subscriber while it
    /// waits for one. It is signalled under the lock, and the subscriber
    /// makes it new before it looks at the items again, so no item waits
    /// unseen while the subscriber sleeps.
    cell: WaitCell,
    cap: usize,
    /// The subscriber has gone away.
    gone: AtomicBool,
}

/// What became of an item offered to a stream.
pub(crate) enum Offer<A: App> {
    Taken,
    /// There was no room. Only an item of the subscription is ever turned
    /// away for that; an answer or a notice always fits.
    Full(Outcome<A>),
    /// Nobody is listening any more.
    Gone(Outcome<A>),
}

impl<A: App> Stream<A> {
    fn new(cap: usize) -> Stream<A> {
        Stream {
            state: Mutex::new(State {
                items: VecDeque::new(),
                ended: false,
            }),
            cell: WaitCell::new(),
            cap: cap.max(1),
            gone: AtomicBool::new(false),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State<A>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn offer(&self, outcome: Outcome<A>) -> Offer<A> {
        if self.gone.load(Ordering::Relaxed) {
            return Offer::Gone(outcome);
        }
        let waiter = {
            let mut state = self.lock();
            if state.ended {
                return Offer::Gone(outcome);
            }
            if matches!(outcome, Outcome::Push { .. }) && state.items.len() >= self.cap {
                return Offer::Full(outcome);
            }
            state.ended = outcome.is_final();
            state.items.push_back(outcome);
            self.cell.signal()
        };
        wake(waiter);
        Offer::Taken
    }

    /// Offers an item a subscription catches up on. It is taken only while
    /// the stream is less than half full, so that the items published while
    /// the subscriber catches up find room when they follow (D274).
    pub(crate) fn offer_early(&self, outcome: Outcome<A>) -> Delivery {
        if self.gone.load(Ordering::Relaxed) {
            return Delivery::Gone;
        }
        let waiter = {
            let mut state = self.lock();
            if state.ended {
                return Delivery::Gone;
            }
            if state.items.len() >= (self.cap / 2).max(1) {
                return Delivery::Full;
            }
            state.items.push_back(outcome);
            self.cell.signal()
        };
        wake(waiter);
        Delivery::Taken
    }

    /// Ends the stream with one last item, whatever room there is.
    pub(crate) fn end(&self, outcome: Outcome<A>) {
        let waiter = {
            let mut state = self.lock();
            if state.ended {
                return;
            }
            state.ended = true;
            state.items.push_back(outcome);
            self.cell.signal()
        };
        wake(waiter);
    }

    /// The next item, or `Ready(None)` once the stream has ended and every
    /// item has been read. `Pending` if nothing is waiting.
    fn look(&self) -> Poll<Option<Outcome<A>>> {
        let mut state = self.lock();
        match state.items.pop_front() {
            Some(item) => Poll::Ready(Some(item)),
            None if state.ended => Poll::Ready(None),
            None => Poll::Pending,
        }
    }

    fn recv(&self) -> Option<Outcome<A>> {
        loop {
            if let Poll::Ready(item) = self.look() {
                return item;
            }
            // Returns at once if an item was queued since the look, or if the
            // signal of an item taken before is still there; the next look
            // tells which.
            self.cell.wait();
            drop(self.cell.reset());
        }
    }

    fn recv_timeout(&self, timeout: Duration) -> Result<Option<Outcome<A>>, TimedOut> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Poll::Ready(item) = self.look() {
                return Ok(item);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(TimedOut);
            }
            if self.cell.register(Waiter::Thread(std::thread::current())) {
                // Only the cell or the deadline ends the wait: an unpark meant
                // for something else makes the thread look and park again.
                while !self.cell.is_signalled() {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    std::thread::park_timeout(deadline - now);
                }
            }
            // Takes the thread back if nothing came, and clears the signal if
            // something did: the next look tells which.
            drop(self.cell.reset());
        }
    }

    fn poll_next(&self, cx: &mut Context<'_>) -> Poll<Option<Outcome<A>>> {
        loop {
            let found = self.look();
            if found.is_ready() {
                return found;
            }
            // A waker that wakes the same task as the one registered at the
            // last poll is not cloned again; another one takes its place.
            if self.cell.register_waker(cx.waker()) {
                return Poll::Pending;
            }
            // An item was queued since the look, or the signal of one taken
            // before is still there.
            drop(self.cell.reset());
        }
    }
}

/// The partition's side of a stream. If the partition goes away without
/// ending the subscription, the subscriber is told instead of waiting for
/// ever.
pub(crate) struct StreamTx<A: App> {
    pub(crate) stream: Arc<Stream<A>>,
}

impl<A: App> Drop for StreamTx<A> {
    fn drop(&mut self) {
        self.stream.end(Outcome::Refused(Refusal::new(
            RefusalCode::Internal,
            "the partition dropped the subscription",
        )));
    }
}

/// A subscription to what is published for one key.
///
/// The first item is [`Outcome::Subscribed`], or [`Outcome::Refused`] if the
/// subscription could not be made. Then come [`Outcome::Push`] items in the
/// order they were published: for a subscription made with
/// [`Handle::subscribe_after`](crate::Handle::subscribe_after), first those
/// published after the mark it asked for, read from the log. The
/// subscription ends with [`Outcome::Lagged`] if the subscriber read too
/// slowly and items had to be dropped, or the log no longer held what it
/// was to catch up from, or [`Outcome::Ended`] if the partition stopped;
/// after that nothing more arrives.
///
/// Dropping the subscription ends it, and stops its catching up.
pub struct Subscription<A: App> {
    stream: Arc<Stream<A>>,
    token: Option<Weak<StreamTx<A>>>,
    shared: Arc<Shared<A>>,
    partition: PartitionId,
    key: SmallBytes,
    follow: Follow,
}

impl<A: App> Subscription<A> {
    pub(crate) fn open(
        shared: &Arc<Shared<A>>,
        key: SmallBytes,
        after: Option<Mark>,
    ) -> Subscription<A> {
        Subscription::open_inner(shared, key, after, None)
    }

    pub(crate) fn open_as(
        shared: &Arc<Shared<A>>,
        key: SmallBytes,
        after: Option<Mark>,
        caller: SmallBytes,
    ) -> Subscription<A> {
        Subscription::open_inner(shared, key, after, Some(caller))
    }

    fn open_inner(
        shared: &Arc<Shared<A>>,
        key: SmallBytes,
        after: Option<Mark>,
        caller: Option<SmallBytes>,
    ) -> Subscription<A> {
        let (partition, routed) = shared.route_key(&key);
        if let Some(after) = after
            && after.partition() != partition
        {
            return Subscription::refused_at(shared, partition, key, Refusal::no_such_position());
        }
        if let Err(refusal) = shared.check_routed_leader(partition, routed) {
            return Subscription::refused_at(shared, partition, key, refusal);
        }
        let follow = after.map_or_else(Follow::new, Follow::from_mark);
        let stream = Arc::new(Stream::new(shared.cfg.subscription_buffer));
        let tx = Arc::new(StreamTx {
            stream: stream.clone(),
        });
        let weak = Arc::downgrade(&tx);
        let request = Request::Subscribe {
            to: Token::Stream(tx),
            key: key.clone(),
            caller,
            after: after.map(Box::new),
            after_incarnation: None,
            promise: Some(zr_core::Promise::Durable),
        };
        let token = match shared.send(partition, request) {
            Ok(()) => Some(weak),
            Err((request, refusal)) => {
                stream.end(Outcome::Refused(refusal));
                drop(request);
                None
            }
        };
        Subscription {
            stream,
            token,
            shared: shared.clone(),
            partition,
            key,
            follow,
        }
    }

    /// A subscription that was refused before it was asked for.
    fn refused_at(
        shared: &Arc<Shared<A>>,
        partition: PartitionId,
        key: SmallBytes,
        refusal: Refusal,
    ) -> Subscription<A> {
        let stream = Arc::new(Stream::new(1));
        stream.end(Outcome::Refused(refusal));
        Subscription {
            stream,
            token: None,
            shared: shared.clone(),
            partition,
            key,
            follow: Follow::new(),
        }
    }

    /// The key subscribed to.
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// The subscription's [`Follow`] tracker, updated with every outcome
    /// returned by [`try_recv`](Subscription::try_recv),
    /// [`recv`](Subscription::recv),
    /// [`recv_timeout`](Subscription::recv_timeout), or
    /// [`next`](Subscription::next).
    pub fn follow(&self) -> &Follow {
        &self.follow
    }

    /// The next item if one is waiting. `None` means nothing is waiting
    /// right now, or the subscription has ended: see
    /// [`Subscription::is_ended`].
    pub fn try_recv(&mut self) -> Option<Outcome<A>> {
        let item = self.stream.lock().items.pop_front();
        if let Some(ref outcome) = item {
            outcome.follow(&mut self.follow);
        }
        item
    }

    /// Whether the subscription has ended and every item has been read.
    pub fn is_ended(&self) -> bool {
        let state = self.stream.lock();
        state.ended && state.items.is_empty()
    }

    /// Blocks until the next item. `None` once the subscription has ended.
    pub fn recv(&mut self) -> Option<Outcome<A>> {
        let item = self.stream.recv();
        if let Some(ref outcome) = item {
            outcome.follow(&mut self.follow);
        }
        item
    }

    /// Blocks until the next item or until `timeout` has passed.
    ///
    /// `Ok(None)` means the subscription has ended; `Err(TimedOut)` that
    /// nothing came in time.
    pub fn recv_timeout(&mut self, timeout: Duration) -> Result<Option<Outcome<A>>, TimedOut> {
        let item = self.stream.recv_timeout(timeout)?;
        if let Some(ref outcome) = item {
            outcome.follow(&mut self.follow);
        }
        Ok(item)
    }

    /// The next item, as a future for any executor. Resolves to `None` once
    /// the subscription has ended.
    #[allow(
        clippy::should_implement_trait,
        reason = "it returns a future, like StreamExt::next; Iterator::next would block"
    )]
    pub fn next(&mut self) -> Next<'_, A> {
        Next {
            stream: &self.stream,
            follow: &mut self.follow,
        }
    }
}

impl<A: App> Drop for Subscription<A> {
    fn drop(&mut self) {
        self.stream.gone.store(true, Ordering::Relaxed);
        // The drop is never refused: if it finds no room it waits in the
        // runtime and goes first once there is room. Only a closed queue
        // lets it go, with the partition.
        if let Some(token) = self.token.take().and_then(|w| w.upgrade()) {
            let request = Request::Drop {
                to: Token::Stream(token),
                key: self.key.clone(),
            };
            let _ = self.shared.send(self.partition, request);
        }
    }
}

/// Nothing arrived in time.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TimedOut;

/// The future returned by [`Subscription::next`].
pub struct Next<'a, A: App> {
    stream: &'a Stream<A>,
    follow: &'a mut Follow,
}

impl<A: App> Future for Next<'_, A> {
    type Output = Option<Outcome<A>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Outcome<A>>> {
        let poll = self.stream.poll_next(cx);
        if let Poll::Ready(Some(ref outcome)) = poll {
            outcome.follow(self.follow);
        }
        poll
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Wake, Waker};

    use bytes::Bytes;
    use zr_core::{Lsn, Position};
    use zr_testkit::ledger::Ledger;

    use crate::slot::WAKES;

    /// The waiters this thread has woken so far, of streams and of slots.
    fn wakes_here() -> u64 {
        WAKES.with(std::cell::Cell::get)
    }

    /// Item `n` of a subscription.
    fn push(n: u64) -> Outcome<Ledger> {
        Outcome::Push {
            key: Bytes::from_static(b"k"),
            place: zr_core::Place::whole(Position {
                lsn: Lsn(n),
                ..Position::default()
            }),
            body: Bytes::new(),
        }
    }

    /// The number of item `n`, or `None` for any other outcome.
    fn number(item: Option<Outcome<Ledger>>) -> Option<u64> {
        match item {
            Some(Outcome::Push { place, .. }) => Some(place.lsn().0),
            _ => None,
        }
    }

    /// Offers item `n`, as often as the stream is full.
    fn offer(stream: &Stream<Ledger>, n: u64) {
        let mut item = push(n);
        loop {
            match stream.offer(item) {
                Offer::Taken => return,
                Offer::Full(back) => {
                    item = back;
                    std::thread::yield_now();
                }
                Offer::Gone(_) => panic!("the subscriber is there"),
            }
        }
    }

    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn items_that_nobody_sleeps_on_wake_nobody() {
        const ITEMS: u64 = 100_000;
        let stream = Arc::new(Stream::<Ledger>::new(1024));
        let producer = {
            let stream = stream.clone();
            std::thread::spawn(move || {
                for n in 0..ITEMS {
                    offer(&stream, n);
                }
                stream.end(Outcome::Unsubscribed);
                wakes_here()
            })
        };
        // The subscriber looks until an item has come, and never sleeps.
        let mut next = 0;
        loop {
            match stream.look() {
                Poll::Ready(Some(Outcome::Unsubscribed)) => {}
                Poll::Ready(Some(item)) => {
                    assert_eq!(number(Some(item)), Some(next));
                    next += 1;
                }
                Poll::Ready(None) => break,
                Poll::Pending => std::hint::spin_loop(),
            }
        }
        assert_eq!(next, ITEMS);
        assert_eq!(
            producer.join().unwrap(),
            0,
            "nobody slept, so none was woken"
        );
    }

    #[test]
    fn a_subscriber_that_sleeps_is_woken_once_for_each_sleep() {
        const ITEMS: u64 = 1_000;
        let stream = Arc::new(Stream::<Ledger>::new(16));
        let producer = {
            let stream = stream.clone();
            std::thread::spawn(move || {
                for n in 0..ITEMS {
                    // Offers only once the subscriber sleeps on the stream.
                    while !stream.cell.has_waiter() {
                        std::thread::yield_now();
                    }
                    offer(&stream, n);
                }
                while !stream.cell.has_waiter() {
                    std::thread::yield_now();
                }
                stream.end(Outcome::Unsubscribed);
                wakes_here()
            })
        };
        for n in 0..ITEMS {
            assert_eq!(number(stream.recv()), Some(n));
        }
        assert!(matches!(stream.recv(), Some(Outcome::Unsubscribed)));
        assert!(stream.recv().is_none());
        assert_eq!(
            producer.join().unwrap(),
            ITEMS + 1,
            "one wake-up for each sleep"
        );
    }

    #[test]
    fn a_task_is_woken_only_for_an_item_that_came_after_it_left_its_waker() {
        let stream = Stream::<Ledger>::new(16);
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let before = wakes_here();
        assert!(stream.poll_next(&mut cx).is_pending());
        offer(&stream, 0);
        offer(&stream, 1);
        assert_eq!(count.0.load(Ordering::SeqCst), 1, "two items, one wake-up");
        for n in 0..2 {
            match stream.poll_next(&mut cx) {
                Poll::Ready(item) => assert_eq!(number(item), Some(n)),
                Poll::Pending => panic!("item {n} is there"),
            }
        }
        // An item that comes while the task is not waiting wakes nobody, and
        // the signal it left does not keep the next poll from waiting.
        offer(&stream, 2);
        match stream.poll_next(&mut cx) {
            Poll::Ready(item) => assert_eq!(number(item), Some(2)),
            Poll::Pending => panic!("item 2 is there"),
        }
        assert!(stream.poll_next(&mut cx).is_pending());
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        stream.end(Outcome::Unsubscribed);
        assert_eq!(count.0.load(Ordering::SeqCst), 2);
        assert_eq!(wakes_here() - before, 2);
    }

    #[test]
    fn a_wait_that_times_out_leaves_no_waiter_behind() {
        let stream = Stream::<Ledger>::new(16);
        assert!(matches!(
            stream.recv_timeout(Duration::from_millis(5)),
            Err(TimedOut)
        ));
        assert!(!stream.cell.has_waiter(), "the thread was taken back");
        let before = wakes_here();
        offer(&stream, 7);
        assert_eq!(wakes_here(), before, "so the item wakes nobody");
        match stream.recv_timeout(Duration::from_secs(5)) {
            Ok(item) => assert_eq!(number(item), Some(7)),
            Err(TimedOut) => panic!("the item is there"),
        }
        // A wait that times out again and again while an item comes still
        // gets it.
        let stream = Arc::new(stream);
        let producer = {
            let stream = stream.clone();
            std::thread::spawn(move || {
                while !stream.cell.has_waiter() {
                    std::thread::yield_now();
                }
                offer(&stream, 8);
            })
        };
        let item = loop {
            if let Ok(item) = stream.recv_timeout(Duration::from_micros(50)) {
                break item;
            }
        };
        assert_eq!(number(item), Some(8));
        producer.join().unwrap();
    }

    #[test]
    fn dropping_all_partition_stream_txs_wakes_live_subscription() {
        let rt = crate::Runtime::builder(Ledger)
            .storage(crate::DirStorage::new(
                zr_io::SimDisk::new(1, zr_io::SimClock::new(0)).dir("data"),
            ))
            .start()
            .unwrap();
        let shared = rt.shared.clone();
        let stream = Arc::new(Stream::<Ledger>::new(4));
        let tx = Arc::new(StreamTx {
            stream: stream.clone(),
        });
        let tx2 = tx.clone();
        let mut sub = Subscription {
            stream,
            token: Some(Arc::downgrade(&tx)),
            shared,
            partition: 0,
            key: SmallBytes::copy_from_slice(b"k"),
            follow: Follow::new(),
        };
        let reader = std::thread::spawn(move || (sub.recv(), sub.recv(), sub.is_ended()));
        while !reader_waiting_note(&tx2) {
            std::thread::yield_now();
        }
        drop(tx);
        assert!(!tx2.stream.lock().ended);
        drop(tx2);
        let (first, second, ended) = reader.join().unwrap();
        assert!(matches!(
            first,
            Some(Outcome::Refused(r)) if r.code == RefusalCode::Internal
        ));
        assert!(second.is_none());
        assert!(ended);
        rt.shutdown();
    }

    fn reader_waiting_note(tx: &StreamTx<Ledger>) -> bool {
        tx.stream.cell.has_waiter()
    }
}
