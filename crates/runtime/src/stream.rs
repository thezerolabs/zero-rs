//! A subscription held by a thread of the embedding program.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use zr_base::SmallBytes;
use zr_core::{App, Lsn, PartitionId, Refusal, RefusalCode};
use zr_engine::{Delivery, Outcome};

use crate::request::{Request, Token};
use crate::shared::Shared;

struct State<A: App> {
    items: VecDeque<Outcome<A>>,
    waker: Option<Waker>,
    /// The last item has been queued. Nothing more will be.
    ended: bool,
}

/// The buffer between a partition core and one subscriber.
pub(crate) struct Stream<A: App> {
    state: Mutex<State<A>>,
    cond: Condvar,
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
                waker: None,
                ended: false,
            }),
            cond: Condvar::new(),
            cap: cap.max(1),
            gone: AtomicBool::new(false),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State<A>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn wake(&self, waker: Option<Waker>) {
        self.cond.notify_all();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn offer(&self, outcome: Outcome<A>) -> Offer<A> {
        if self.gone.load(Ordering::Relaxed) {
            return Offer::Gone(outcome);
        }
        let waker = {
            let mut state = self.lock();
            if state.ended {
                return Offer::Gone(outcome);
            }
            if matches!(outcome, Outcome::Push { .. }) && state.items.len() >= self.cap {
                return Offer::Full(outcome);
            }
            state.ended = outcome.is_final();
            state.items.push_back(outcome);
            state.waker.take()
        };
        self.wake(waker);
        Offer::Taken
    }

    /// Offers an item a subscription catches up on. It is taken only while
    /// the stream is less than half full, so that the items published while
    /// the subscriber catches up find room when they follow (DX0305).
    pub(crate) fn offer_early(&self, outcome: Outcome<A>) -> Delivery {
        if self.gone.load(Ordering::Relaxed) {
            return Delivery::Gone;
        }
        let waker = {
            let mut state = self.lock();
            if state.ended {
                return Delivery::Gone;
            }
            if state.items.len() >= (self.cap / 2).max(1) {
                return Delivery::Full;
            }
            state.items.push_back(outcome);
            state.waker.take()
        };
        self.wake(waker);
        Delivery::Taken
    }

    /// Ends the stream with one last item, whatever room there is.
    pub(crate) fn end(&self, outcome: Outcome<A>) {
        let waker = {
            let mut state = self.lock();
            if state.ended {
                return;
            }
            state.ended = true;
            state.items.push_back(outcome);
            state.waker.take()
        };
        self.wake(waker);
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
/// published after the position it asked for, read from the log. The
/// subscription ends with [`Outcome::Lagged`] if the subscriber read too
/// slowly and items had to be dropped, or the log no longer held what it
/// was to catch up from, or [`Outcome::Ended`] if the partition stopped;
/// after that nothing more arrives.
///
/// Dropping the subscription ends it, and stops its catching up.
pub struct Subscription<A: App> {
    stream: Arc<Stream<A>>,
    token: Option<Arc<StreamTx<A>>>,
    shared: Arc<Shared<A>>,
    partition: PartitionId,
    key: SmallBytes,
}

impl<A: App> Subscription<A> {
    pub(crate) fn open(
        shared: &Arc<Shared<A>>,
        key: SmallBytes,
        after: Option<Lsn>,
    ) -> Subscription<A> {
        let stream = Arc::new(Stream::new(shared.cfg.subscription_buffer));
        let token = Arc::new(StreamTx {
            stream: stream.clone(),
        });
        let partition = shared.partition_of(&key);
        let request = Request::Subscribe {
            to: Token::Stream(token.clone()),
            key: key.clone(),
            after,
        };
        let token = match shared.send(partition, request) {
            Ok(()) => Some(token),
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
        }
    }

    /// A subscription that was refused before it was asked for.
    pub(crate) fn refused(
        shared: &Arc<Shared<A>>,
        key: SmallBytes,
        refusal: Refusal,
    ) -> Subscription<A> {
        let stream = Arc::new(Stream::new(1));
        stream.end(Outcome::Refused(refusal));
        Subscription {
            stream,
            token: None,
            shared: shared.clone(),
            partition: shared.partition_of(&key),
            key,
        }
    }

    /// The key subscribed to.
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// The next item if one is waiting. `None` means nothing is waiting
    /// right now, or the subscription has ended: see
    /// [`Subscription::is_ended`].
    pub fn try_recv(&mut self) -> Option<Outcome<A>> {
        self.stream.lock().items.pop_front()
    }

    /// Whether the subscription has ended and every item has been read.
    pub fn is_ended(&self) -> bool {
        let state = self.stream.lock();
        state.ended && state.items.is_empty()
    }

    /// Blocks until the next item. `None` once the subscription has ended.
    pub fn recv(&mut self) -> Option<Outcome<A>> {
        let mut state = self.stream.lock();
        loop {
            if let Some(item) = state.items.pop_front() {
                return Some(item);
            }
            if state.ended {
                return None;
            }
            state = self
                .stream
                .cond
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    /// Blocks until the next item or until `timeout` has passed.
    ///
    /// `Ok(None)` means the subscription has ended; `Err(TimedOut)` that
    /// nothing came in time.
    pub fn recv_timeout(&mut self, timeout: Duration) -> Result<Option<Outcome<A>>, TimedOut> {
        let deadline = Instant::now() + timeout;
        let mut state = self.stream.lock();
        loop {
            if let Some(item) = state.items.pop_front() {
                return Ok(Some(item));
            }
            if state.ended {
                return Ok(None);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(TimedOut);
            }
            state = self
                .stream
                .cond
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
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
        }
    }
}

impl<A: App> Drop for Subscription<A> {
    fn drop(&mut self) {
        self.stream.gone.store(true, Ordering::Relaxed);
        // Best effort. If the queue is full the partition finds out the next
        // time it has an item for this subscriber.
        if let Some(token) = self.token.take() {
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
}

impl<A: App> Future for Next<'_, A> {
    type Output = Option<Outcome<A>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Outcome<A>>> {
        let mut state = self.stream.lock();
        if let Some(item) = state.items.pop_front() {
            return Poll::Ready(Some(item));
        }
        if state.ended {
            return Poll::Ready(None);
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}
