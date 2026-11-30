//! A value that arrives once, and the handle that waits for it.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

/// How long a blocking wait looks before it sleeps. A request that needs the
/// disk takes far longer than this; one that does not is often answered
/// within it.
const SPINS: u32 = 200;

struct Inner<T> {
    value: Option<T>,
    waker: Option<Waker>,
    taken: bool,
}

pub(crate) struct Slot<T> {
    ready: AtomicBool,
    inner: Mutex<Inner<T>>,
    cond: Condvar,
}

impl<T> Slot<T> {
    fn new(value: Option<T>) -> Arc<Slot<T>> {
        Arc::new(Slot {
            ready: AtomicBool::new(value.is_some()),
            inner: Mutex::new(Inner {
                value,
                waker: None,
                taken: false,
            }),
            cond: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner<T>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Sets the value and wakes whoever waits. Only the first value counts.
    fn fill(&self, value: T) {
        let waker = {
            let mut inner = self.lock();
            if inner.value.is_some() || inner.taken {
                return;
            }
            inner.value = Some(value);
            self.ready.store(true, Ordering::Release);
            inner.waker.take()
        };
        self.cond.notify_all();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// What a waiter is told when the thread that owed it a value went away
/// without giving one.
pub(crate) trait Abandoned {
    fn abandoned() -> Self;
}

/// The sending side of a slot. If it is dropped without a value, the waiter
/// gets [`Abandoned::abandoned`] instead of waiting for ever.
pub(crate) struct SlotTx<T: Abandoned> {
    slot: Arc<Slot<T>>,
}

impl<T: Abandoned> SlotTx<T> {
    pub(crate) fn fill(&self, value: T) {
        self.slot.fill(value);
    }
}

impl<T: Abandoned> Drop for SlotTx<T> {
    fn drop(&mut self) {
        if !self.slot.is_ready() {
            self.slot.fill(T::abandoned());
        }
    }
}

/// A slot and the call that waits on it.
pub(crate) fn pair<T: Abandoned>() -> (SlotTx<T>, Call<T>) {
    let slot = Slot::new(None);
    (SlotTx { slot: slot.clone() }, Call { slot })
}

/// A call whose result is known already.
pub(crate) fn done<T>(value: T) -> Call<T> {
    Call {
        slot: Slot::new(Some(value)),
    }
}

/// The result of a request to the runtime, on its way.
///
/// It is a future, for any executor: `call.await`. From a plain thread, use
/// [`Call::wait`]. The request has been queued whether or not anyone waits.
#[must_use = "the request was sent, but its result is being thrown away"]
pub struct Call<T> {
    slot: Arc<Slot<T>>,
}

impl<T> Call<T> {
    /// Whether the result has arrived.
    pub fn is_ready(&self) -> bool {
        self.slot.is_ready()
    }

    /// Blocks the calling thread until the result arrives.
    pub fn wait(self) -> T {
        for _ in 0..SPINS {
            if self.slot.is_ready() {
                break;
            }
            std::hint::spin_loop();
        }
        let mut inner = self.slot.lock();
        loop {
            if let Some(value) = inner.value.take() {
                inner.taken = true;
                return value;
            }
            inner = self
                .slot
                .cond
                .wait(inner)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    /// Blocks until the result arrives or `timeout` has passed. On a timeout
    /// the call is handed back and can be waited on again.
    pub fn wait_timeout(self, timeout: Duration) -> Result<T, Call<T>> {
        let deadline = Instant::now() + timeout;
        {
            let mut inner = self.slot.lock();
            loop {
                if let Some(value) = inner.value.take() {
                    inner.taken = true;
                    return Ok(value);
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                inner = self
                    .slot
                    .cond
                    .wait_timeout(inner, deadline - now)
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .0;
            }
        }
        Err(self)
    }
}

impl<T> Future for Call<T> {
    type Output = T;

    /// # Panics
    ///
    /// If polled again after it has returned the result.
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let mut inner = self.slot.lock();
        if let Some(value) = inner.value.take() {
            inner.taken = true;
            return Poll::Ready(value);
        }
        assert!(
            !inner.taken,
            "a call was polled after it had returned its result"
        );
        inner.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::task::Wake;

    impl Abandoned for u32 {
        fn abandoned() -> u32 {
            u32::MAX
        }
    }

    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_value_reaches_a_blocked_waiter() {
        let (tx, call) = pair::<u32>();
        assert!(!call.is_ready());
        let waiter = std::thread::spawn(move || call.wait());
        std::thread::sleep(Duration::from_millis(20));
        tx.fill(7);
        tx.fill(8);
        assert_eq!(waiter.join().unwrap(), 7, "only the first value counts");
    }

    #[test]
    fn a_dropped_sender_does_not_leave_the_waiter_hanging() {
        let (tx, call) = pair::<u32>();
        drop(tx);
        assert_eq!(call.wait(), u32::MAX);
        let (tx, call) = pair::<u32>();
        tx.fill(1);
        drop(tx);
        assert_eq!(call.wait(), 1);
    }

    #[test]
    fn a_timeout_hands_the_call_back() {
        let (tx, call) = pair::<u32>();
        let call = call
            .wait_timeout(Duration::from_millis(5))
            .expect_err("nothing yet");
        tx.fill(3);
        assert_eq!(call.wait_timeout(Duration::from_secs(5)).ok(), Some(3));
        assert_eq!(done(9u32).wait(), 9);
    }

    #[test]
    fn as_a_future_it_wakes_its_task() {
        let (tx, mut call) = pair::<u32>();
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut call).poll(&mut cx).is_pending());
        assert_eq!(count.0.load(Ordering::SeqCst), 0);
        tx.fill(5);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        assert_eq!(Pin::new(&mut call).poll(&mut cx), Poll::Ready(5));
    }
}
