//! A value that arrives once, and the handle that waits for it.
//!
//! A slot is used again once its call is over: each thread keeps a few idle
//! slots for the calls it makes next, so that a call allocates nothing once
//! the thread is warm (DX0106). Each use of a slot has a generation of its
//! own, and a sender holds the generation it was made for, so a sender that
//! outlives its call can neither give a value to the call that uses the slot
//! next nor wake it.

use std::any::Any;
use std::cell::RefCell;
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

/// How many idle slots a thread keeps, of all types together. A thread with
/// more calls on their way than this makes new slots for the rest.
const IDLE_SLOTS: usize = 64;

thread_local! {
    /// The idle slots of this thread, of any type of value.
    static IDLE: RefCell<Vec<Arc<dyn Any + Send + Sync>>> = const { RefCell::new(Vec::new()) };
}

/// An idle slot of this thread for a value of type `T`, if it has one.
fn idle<T: Send + 'static>() -> Option<Arc<Slot<T>>> {
    IDLE.try_with(|slots| {
        let mut slots = slots.try_borrow_mut().ok()?;
        let at = slots.iter().rposition(|slot| slot.is::<Slot<T>>())?;
        slots.swap_remove(at).downcast().ok()
    })
    .ok()
    .flatten()
}

/// Keeps a slot whose call is over for a later call of this thread, if there
/// is room. A slot that is not kept is let go once the borrow has ended.
fn keep<T: Send + 'static>(slot: Arc<Slot<T>>) {
    let slot: Arc<dyn Any + Send + Sync> = slot;
    let _not_kept = IDLE.try_with(move |slots| match slots.try_borrow_mut() {
        Ok(mut slots) if slots.len() < IDLE_SLOTS => {
            slots.push(slot);
            None
        }
        _ => Some(slot),
    });
}

/// A slot for a new call: one of this thread's idle slots, or a new one.
fn free_slot<T: Send + 'static>() -> Arc<Slot<T>> {
    idle().unwrap_or_else(|| Arc::new(Slot::new()))
}

struct Inner<T> {
    /// Which use of the slot this is. It changes when a call is over, so a
    /// sender made for an earlier use finds it changed and does nothing.
    generation: u64,
    value: Option<T>,
    waker: Option<Waker>,
    /// The senders of this use that have not gone. The last to go without a
    /// value tells the call that none is coming.
    senders: usize,
}

impl<T> Inner<T> {
    /// Ends this use of the slot. Returns what it left behind, to be dropped
    /// once the lock is let go.
    fn end(&mut self) -> (Option<T>, Option<Waker>) {
        self.generation += 1;
        self.senders = 0;
        (self.value.take(), self.waker.take())
    }
}

pub(crate) struct Slot<T> {
    /// Whether the current use has its value. Read without the lock.
    ready: AtomicBool,
    inner: Mutex<Inner<T>>,
    cond: Condvar,
}

impl<T> Slot<T> {
    fn new() -> Slot<T> {
        Slot {
            ready: AtomicBool::new(false),
            inner: Mutex::new(Inner {
                generation: 0,
                value: None,
                waker: None,
                senders: 0,
            }),
            cond: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner<T>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Starts a use of the slot, with one sender, or with its value if that
    /// is known already. Returns the use's generation.
    fn begin(&self, value: Option<T>) -> u64 {
        let mut inner = self.lock();
        inner.senders = usize::from(value.is_none());
        self.ready.store(value.is_some(), Ordering::Release);
        inner.value = value;
        inner.generation
    }

    /// Sets the value of the use `generation` and wakes whoever waits. Only
    /// the first value counts, and a use that is over takes none.
    fn fill(&self, generation: u64, value: T) {
        let waker = {
            let mut inner = self.lock();
            if inner.generation != generation || inner.value.is_some() {
                return;
            }
            inner.value = Some(value);
            self.ready.store(true, Ordering::Release);
            inner.waker.take()
        };
        self.wake(waker);
    }

    fn add_sender(&self, generation: u64) {
        let mut inner = self.lock();
        if inner.generation == generation {
            inner.senders += 1;
        }
    }

    /// A sender of the use `generation` has gone. If it was the last and no
    /// value came, the waiter is told that none is coming.
    fn sender_gone(&self, generation: u64)
    where
        T: Abandoned,
    {
        let waker = {
            let mut inner = self.lock();
            if inner.generation != generation {
                return;
            }
            inner.senders -= 1;
            if inner.senders > 0 || inner.value.is_some() {
                return;
            }
            inner.value = Some(T::abandoned());
            self.ready.store(true, Ordering::Release);
            inner.waker.take()
        };
        self.wake(waker);
    }

    /// Wakes the waiter after the lock is let go, so that it does not wake
    /// only to wait for the lock. By then the call may be over and the slot
    /// in use by the next one, whose waiter then wakes for nothing, looks,
    /// and waits again, as any waiter on a condition variable must. The
    /// waker, by contrast, was taken under the lock and is always the one
    /// of the use that got the value.
    fn wake(&self, waker: Option<Waker>) {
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
///
/// A clone sends to the same call, and the call is told that no value is
/// coming only when the last of them goes without one. Two senders are
/// equal when they send to the same call.
pub(crate) struct SlotTx<T: Abandoned> {
    slot: Arc<Slot<T>>,
    /// The use of the slot this sender is for.
    generation: u64,
}

impl<T: Abandoned> SlotTx<T> {
    pub(crate) fn fill(&self, value: T) {
        self.slot.fill(self.generation, value);
    }
}

impl<T: Abandoned> Clone for SlotTx<T> {
    fn clone(&self) -> SlotTx<T> {
        self.slot.add_sender(self.generation);
        SlotTx {
            slot: self.slot.clone(),
            generation: self.generation,
        }
    }
}

impl<T: Abandoned> PartialEq for SlotTx<T> {
    fn eq(&self, other: &SlotTx<T>) -> bool {
        Arc::ptr_eq(&self.slot, &other.slot) && self.generation == other.generation
    }
}

impl<T: Abandoned> Drop for SlotTx<T> {
    fn drop(&mut self) {
        // A slot with a value is owed nothing more: either the value is this
        // use's, or the use is over and the slot serves a later call, which
        // is none of this sender's business.
        if !self.slot.is_ready() {
            self.slot.sender_gone(self.generation);
        }
    }
}

/// A slot and the call that waits on it.
pub(crate) fn pair<T: Abandoned + Send + 'static>() -> (SlotTx<T>, Call<T>) {
    let slot = free_slot::<T>();
    let generation = slot.begin(None);
    let tx = SlotTx {
        slot: slot.clone(),
        generation,
    };
    (tx, Call::new(slot))
}

/// A call whose result is known already.
pub(crate) fn done<T: Send + 'static>(value: T) -> Call<T> {
    let slot = free_slot::<T>();
    slot.begin(Some(value));
    Call::new(slot)
}

/// The result of a request to the runtime, on its way.
///
/// It is a future, for any executor: `call.await`. From a plain thread, use
/// [`Call::wait`]. The request has been queued whether or not anyone waits.
#[must_use = "the request was sent, but its result is being thrown away"]
pub struct Call<T> {
    /// The slot, until the result has been taken from it.
    slot: Option<Arc<Slot<T>>>,
    /// Keeps the slot for a later call, once this one is over.
    keep: fn(Arc<Slot<T>>),
}

/// The panic of a call used after it gave its result.
const OVER: &str = "a call was polled after it had returned its result";

impl<T> Call<T> {
    fn new(slot: Arc<Slot<T>>) -> Call<T>
    where
        T: Send + 'static,
    {
        Call {
            slot: Some(slot),
            keep: keep::<T>,
        }
    }

    /// Whether the result has arrived.
    pub fn is_ready(&self) -> bool {
        self.slot.as_ref().is_none_or(|slot| slot.is_ready())
    }

    /// Blocks the calling thread until the result arrives.
    pub fn wait(mut self) -> T {
        let slot = self.slot.take().expect(OVER);
        for _ in 0..SPINS {
            if slot.is_ready() {
                break;
            }
            std::hint::spin_loop();
        }
        let mut inner = slot.lock();
        let (value, left) = loop {
            if let Some(value) = inner.value.take() {
                break (value, inner.end());
            }
            inner = slot
                .cond
                .wait(inner)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        };
        drop(inner);
        drop(left);
        (self.keep)(slot);
        value
    }

    /// Blocks until the result arrives or `timeout` has passed. On a timeout
    /// the call is handed back and can be waited on again.
    pub fn wait_timeout(mut self, timeout: Duration) -> Result<T, Call<T>> {
        let deadline = Instant::now() + timeout;
        let slot = self.slot.take().expect(OVER);
        let mut inner = slot.lock();
        let taken = loop {
            if let Some(value) = inner.value.take() {
                break Some((value, inner.end()));
            }
            let now = Instant::now();
            if now >= deadline {
                break None;
            }
            inner = slot
                .cond
                .wait_timeout(inner, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        };
        drop(inner);
        match taken {
            Some((value, left)) => {
                drop(left);
                (self.keep)(slot);
                Ok(value)
            }
            None => {
                self.slot = Some(slot);
                Err(self)
            }
        }
    }
}

impl<T> Future for Call<T> {
    type Output = T;

    /// # Panics
    ///
    /// If polled again after it has returned the result.
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let slot = self.slot.take().expect(OVER);
        let mut inner = slot.lock();
        if let Some(value) = inner.value.take() {
            let left = inner.end();
            drop(inner);
            drop(left);
            (self.keep)(slot);
            return Poll::Ready(value);
        }
        inner.waker = Some(cx.waker().clone());
        drop(inner);
        self.slot = Some(slot);
        Poll::Pending
    }
}

impl<T> Drop for Call<T> {
    /// A call dropped before it took its result ends its use of the slot, so
    /// that the result, if it still comes, is dropped by its sender.
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            let left = slot.lock().end();
            drop(left);
            (self.keep)(slot);
        }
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

    impl Abandoned for u64 {
        fn abandoned() -> u64 {
            u64::MAX
        }
    }

    impl Abandoned for Arc<()> {
        fn abandoned() -> Arc<()> {
            Arc::new(())
        }
    }

    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl<T> Call<T> {
        /// The slot the call waits on, to tell whether a slot is used again.
        fn slot_ptr(&self) -> *const () {
            self.slot
                .as_ref()
                .map_or(std::ptr::null(), |slot| Arc::as_ptr(slot).cast())
        }
    }

    fn idle_slots() -> usize {
        IDLE.with(|slots| slots.borrow().len())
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

    #[test]
    fn a_future_polled_with_another_waker_wakes_the_last_one() {
        let (tx, mut call) = pair::<u32>();
        let first = Arc::new(Count(AtomicUsize::new(0)));
        let second = Arc::new(Count(AtomicUsize::new(0)));
        let first_waker = Waker::from(first.clone());
        let second_waker = Waker::from(second.clone());
        let mut cx = Context::from_waker(&first_waker);
        assert!(Pin::new(&mut call).poll(&mut cx).is_pending());
        let mut cx = Context::from_waker(&second_waker);
        assert!(Pin::new(&mut call).poll(&mut cx).is_pending());
        tx.fill(5);
        assert_eq!(first.0.load(Ordering::SeqCst), 0);
        assert_eq!(second.0.load(Ordering::SeqCst), 1);
        assert_eq!(Pin::new(&mut call).poll(&mut cx), Poll::Ready(5));
    }

    #[test]
    #[should_panic(expected = "a call was polled after it had returned its result")]
    fn a_call_polled_after_its_result_panics() {
        let (tx, mut call) = pair::<u32>();
        tx.fill(1);
        let waker = Waker::from(Arc::new(Count(AtomicUsize::new(0))));
        let mut cx = Context::from_waker(&waker);
        assert_eq!(Pin::new(&mut call).poll(&mut cx), Poll::Ready(1));
        let _ = Pin::new(&mut call).poll(&mut cx);
    }

    #[test]
    fn a_caller_may_go_away_before_its_value_arrives() {
        let value = Arc::new(());
        let (tx, call) = pair::<Arc<()>>();
        drop(call);
        tx.fill(value.clone());
        assert_eq!(Arc::strong_count(&value), 1, "a late value is dropped");
        drop(tx);
        let (tx, call) = pair::<Arc<()>>();
        tx.fill(value.clone());
        drop(call);
        assert_eq!(Arc::strong_count(&value), 1, "a value goes with its call");
        drop(tx);
    }

    #[test]
    fn a_call_hears_that_no_value_is_coming_only_when_its_last_sender_goes() {
        let (tx, call) = pair::<u32>();
        let copy = tx.clone();
        assert!(copy == tx, "a clone sends to the same call");
        drop(tx);
        assert!(!call.is_ready());
        drop(copy);
        assert_eq!(call.wait(), u32::MAX);
    }

    #[test]
    fn a_slot_used_again_takes_nothing_from_an_earlier_sender() {
        // The first caller goes away before its value arrives.
        let (early, call) = pair::<u32>();
        let slot = call.slot_ptr();
        drop(call);
        let (tx, call) = pair::<u32>();
        assert_eq!(call.slot_ptr(), slot, "the slot is used again");
        assert!(early != tx, "the senders are for different calls");
        early.fill(1);
        assert!(!call.is_ready(), "an earlier sender's value does not count");
        drop(early);
        assert!(!call.is_ready(), "nor does an earlier sender going away");
        // The next caller takes its value while a sender is still about.
        let late = tx.clone();
        tx.fill(2);
        drop(tx);
        assert_eq!(call.wait(), 2);
        let (tx, call) = pair::<u32>();
        assert_eq!(call.slot_ptr(), slot);
        late.fill(3);
        drop(late);
        assert!(!call.is_ready());
        tx.fill(4);
        assert_eq!(call.wait(), 4);
    }

    #[test]
    fn a_slot_used_again_is_not_woken_by_an_earlier_sender() {
        let (early, call) = pair::<u32>();
        let slot = call.slot_ptr();
        drop(call);
        let (tx, mut call) = pair::<u32>();
        assert_eq!(call.slot_ptr(), slot, "the slot is used again");
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut call).poll(&mut cx).is_pending());
        early.fill(1);
        drop(early);
        assert_eq!(count.0.load(Ordering::SeqCst), 0);
        assert!(Pin::new(&mut call).poll(&mut cx).is_pending());
        tx.fill(2);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        assert_eq!(Pin::new(&mut call).poll(&mut cx), Poll::Ready(2));
    }

    #[test]
    fn a_thread_keeps_a_bounded_number_of_idle_slots_each_for_its_own_type() {
        IDLE.with(|slots| slots.borrow_mut().clear());
        let calls: Vec<Call<u32>> = (0..IDLE_SLOTS + 8).map(|_| pair::<u32>().1).collect();
        assert_eq!(idle_slots(), 0);
        drop(calls);
        assert_eq!(idle_slots(), IDLE_SLOTS, "the rest were let go");
        let (tx, call) = pair::<u64>();
        assert_eq!(idle_slots(), IDLE_SLOTS, "no slot of another type is taken");
        tx.fill(7);
        assert_eq!(call.wait(), 7);
        assert_eq!(idle_slots(), IDLE_SLOTS);
        let (_tx, call) = pair::<u32>();
        assert_eq!(idle_slots(), IDLE_SLOTS - 1);
        drop(call);
        assert_eq!(idle_slots(), IDLE_SLOTS);
    }

    #[test]
    fn slots_used_again_between_threads_carry_only_their_own_values() {
        use std::collections::VecDeque;
        use std::sync::mpsc::{self, TryRecvError};

        let (send, receive) = mpsc::channel::<(u64, SlotTx<u64>)>();
        // Answers in a shuffled order whatever has come when nothing more is
        // waiting, or every eight, and leaves every seventh call unanswered.
        let answerer = std::thread::spawn(move || {
            let mut rng = zr_base::Rng::new(11);
            let mut held = Vec::new();
            loop {
                match receive.try_recv() {
                    Ok(sent) => {
                        held.push(sent);
                        if held.len() < 8 {
                            continue;
                        }
                    }
                    Err(TryRecvError::Empty) if held.is_empty() => match receive.recv() {
                        Ok(sent) => {
                            held.push(sent);
                            continue;
                        }
                        Err(_) => break,
                    },
                    Err(TryRecvError::Disconnected) if held.is_empty() => break,
                    Err(_) => {}
                }
                while !held.is_empty() {
                    let at = rng.below(held.len() as u64) as usize;
                    let (id, tx) = held.swap_remove(at);
                    if !id.is_multiple_of(7) {
                        tx.fill(id);
                    }
                }
            }
        });
        let check = |id: u64, value: u64| {
            let expected = if id.is_multiple_of(7) { u64::MAX } else { id };
            assert_eq!(value, expected, "call {id}");
        };
        let mut waiting = VecDeque::new();
        for id in 0..20_000u64 {
            let (tx, call) = pair::<u64>();
            send.send((id, tx)).unwrap();
            if id.is_multiple_of(5) {
                // This caller goes away before its value arrives.
                drop(call);
                continue;
            }
            waiting.push_back((id, call));
            if waiting.len() > 16 {
                let (id, call) = waiting.pop_front().unwrap();
                check(id, call.wait());
            }
        }
        drop(send);
        for (id, call) in waiting {
            check(id, call.wait());
        }
        answerer.join().unwrap();
    }
}
