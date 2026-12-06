//! A value that arrives once, and the handle that waits for it.
//!
//! A slot is used again once its call is over: each thread keeps a few idle
//! slots for the calls it makes next, so that a call allocates nothing once
//! the thread is warm (D251). A call that ends on another thread than the
//! one that made it sends its slot back to that thread, so that a thread
//! whose calls are waited on elsewhere allocates nothing either
//! (DX12007). Each use of a slot has a generation of its
//! own, and a sender holds the generation it was made for, so a sender that
//! outlives its call can neither give a value to the call that uses the slot
//! next nor wake it.
//!
//! The value, the generation and the count of senders are kept under the
//! slot's mutex. Whether the value has come, and who waits for it, is the
//! slot's [`WaitCell`]: a value that nobody sleeps on is given without a
//! system call, and only a caller that registered before it slept is woken
//! (DX12003).

use std::any::Any;
use std::cell::RefCell;
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use zr_base::{WaitCell, Waiter, mpsc};

/// How long a blocking wait looks before it sleeps. A request that needs the
/// disk takes far longer than this; one that does not is often answered
/// within it.
const SPINS: u32 = 200;

/// How many idle slots a thread keeps, of all types together, and how many
/// can be on their way back to it from other threads. A thread with more
/// calls on their way than this makes new slots for the rest.
const IDLE_SLOTS: usize = 64;

/// A slot of any type of value, idle or on its way back to its thread.
type AnySlot = Arc<dyn Any + Send + Sync>;

/// Where the slots of one thread come back to it from the threads that
/// ended their calls. Each slot the thread makes holds it.
struct Home {
    back: mpsc::Sender<AnySlot>,
}

/// A thread's own end of its [`Home`].
struct Returns {
    home: Arc<Home>,
    returned: mpsc::Receiver<AnySlot>,
}

impl Drop for Returns {
    /// The thread is ending: no slot can come back to it any more, and those
    /// on their way are let go.
    fn drop(&mut self) {
        self.returned.close(drop);
    }
}

thread_local! {
    /// The idle slots of this thread, of any type of value.
    static IDLE: RefCell<Vec<AnySlot>> = const { RefCell::new(Vec::new()) };
    /// The slots of this thread whose calls other threads ended. Made with
    /// the first slot the thread makes.
    static RETURNS: RefCell<Option<Returns>> = const { RefCell::new(None) };
}

/// An idle slot of this thread for a value of type `T`, if it has one: one
/// it kept, or one that another thread sent back.
fn idle<T: Send + 'static>() -> Option<Arc<Slot<T>>> {
    IDLE.try_with(|slots| {
        let mut slots = slots.try_borrow_mut().ok()?;
        let at = slots.iter().rposition(|slot| slot.is::<Slot<T>>())?;
        slots.swap_remove(at).downcast().ok()
    })
    .ok()
    .flatten()
    .or_else(returned)
}

/// A slot of this thread for a value of type `T` that another thread sent
/// back, if one has come. The slots of other types that came back before it
/// are kept, as many as there is room for.
fn returned<T: Send + 'static>() -> Option<Arc<Slot<T>>> {
    RETURNS
        .try_with(|returns| {
            let mut returns = returns.try_borrow_mut().ok()?;
            let returns = returns.as_mut()?;
            while let Some(slot) = returns.returned.pop() {
                match slot.downcast() {
                    Ok(slot) => return Some(slot),
                    Err(other) => keep_here(other),
                }
            }
            None
        })
        .ok()
        .flatten()
}

/// This thread's home, made the first time the thread makes a slot. `None`
/// while the thread is ending.
fn home() -> Option<Arc<Home>> {
    RETURNS
        .try_with(|returns| {
            let mut returns = returns.try_borrow_mut().ok()?;
            let returns = returns.get_or_insert_with(|| {
                let (back, returned) = mpsc::channel(IDLE_SLOTS);
                Returns {
                    home: Arc::new(Home { back }),
                    returned,
                }
            });
            Some(returns.home.clone())
        })
        .ok()
        .flatten()
}

/// Whether `home` is this thread's.
fn is_here(home: &Arc<Home>) -> bool {
    RETURNS
        .try_with(|returns| {
            returns.try_borrow().is_ok_and(|returns| {
                returns
                    .as_ref()
                    .is_some_and(|returns| Arc::ptr_eq(&returns.home, home))
            })
        })
        .unwrap_or(false)
}

/// Keeps a slot whose call is over for a later call of the thread that made
/// it: among this thread's idle slots if it is this thread's, or sent back
/// to its own thread. A slot that is not kept, for want of room or because
/// its thread has ended, is let go.
fn keep<T: Send + 'static>(slot: Arc<Slot<T>>) {
    if slot.home.as_ref().is_some_and(|home| !is_here(home)) {
        let home = slot.home.clone().expect("the slot has a home");
        let _not_kept = home.back.push(slot);
        return;
    }
    keep_here(slot);
}

/// Keeps a slot among this thread's idle slots, if there is room. A slot that
/// is not kept is let go once the borrow has ended.
fn keep_here(slot: AnySlot) {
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
    idle().unwrap_or_else(|| Arc::new(Slot::new(home())))
}

#[cfg(test)]
thread_local! {
    /// The waiters this thread has woken, of slots and of streams: a value
    /// that nobody sleeps on wakes nobody.
    pub(crate) static WAKES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Wakes the waiter that a signal handed back, if there is one. Called once
/// the lock under which the signal was given has been let go, so that the
/// waiter does not wake only to wait for that lock.
pub(crate) fn wake(waiter: Option<Waiter>) {
    if let Some(waiter) = waiter {
        #[cfg(test)]
        WAKES.with(|wakes| wakes.set(wakes.get() + 1));
        waiter.wake();
    }
}

struct Inner<T> {
    /// Which use of the slot this is. It changes when a call is over, so a
    /// sender made for an earlier use finds it changed and does nothing.
    generation: u64,
    value: Option<T>,
    /// The senders of this use that have not gone. The last to go without a
    /// value tells the call that none is coming.
    senders: usize,
}

pub(crate) struct Slot<T> {
    inner: Mutex<Inner<T>>,
    /// Signalled once the present use has its value, and holds the caller
    /// that waits for it. It is signalled and made new only under the lock,
    /// so whatever it says is about the present use; a sender of an earlier
    /// use, which finds the generation changed, never touches it.
    cell: WaitCell,
    /// The thread that made the slot, which a call that ends on another
    /// thread sends it back to.
    home: Option<Arc<Home>>,
}

impl<T> Slot<T> {
    fn new(home: Option<Arc<Home>>) -> Slot<T> {
        Slot {
            inner: Mutex::new(Inner {
                generation: 0,
                value: None,
                senders: 0,
            }),
            cell: WaitCell::new(),
            home,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner<T>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Whether the present use has its value. Read without the lock.
    fn is_ready(&self) -> bool {
        self.cell.is_signalled()
    }

    /// Starts a use of the slot, with one sender, or with its value if that
    /// is known already. Returns the use's generation.
    fn begin(&self, value: Option<T>) -> u64 {
        let mut inner = self.lock();
        let known = value.is_some();
        inner.senders = usize::from(!known);
        inner.value = value;
        if known {
            // The use has only begun, so nobody waits on it yet.
            let nobody = self.cell.signal();
            debug_assert!(nobody.is_none());
        }
        inner.generation
    }

    /// Sets the value of the use `generation` and wakes the caller if it
    /// sleeps on it. Only the first value counts, and a use that is over
    /// takes none.
    fn fill(&self, generation: u64, value: T) {
        let waiter = {
            let mut inner = self.lock();
            if inner.generation != generation || inner.value.is_some() {
                return;
            }
            inner.value = Some(value);
            self.cell.signal()
        };
        wake(waiter);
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
        let waiter = {
            let mut inner = self.lock();
            if inner.generation != generation {
                return;
            }
            inner.senders -= 1;
            if inner.senders > 0 || inner.value.is_some() {
                return;
            }
            inner.value = Some(T::abandoned());
            self.cell.signal()
        };
        wake(waiter);
    }

    /// Ends the present use of the slot: no sender of it can give a value
    /// or wake anyone any more. Returns the use's value if it came, and the
    /// waiter that was still registered, both to be dropped once the lock
    /// is let go.
    ///
    /// The waiter of a use that got its value was taken out under the lock
    /// by the sender that gave it, and is woken after. By then the slot may
    /// serve the next call, whose waiter may then wake for nothing; it finds
    /// its cell not signalled and sleeps again.
    fn end(&self) -> (Option<T>, Option<Waiter>) {
        let mut inner = self.lock();
        inner.generation += 1;
        inner.senders = 0;
        // Under the lock no signal of this slot is under way, so this never
        // waits for one.
        (inner.value.take(), self.cell.reset())
    }

    /// Ends the present use of a slot whose cell is signalled, and hands back
    /// its value.
    fn take(&self) -> T {
        let (value, left) = self.end();
        drop(left);
        value.expect("a slot that is signalled holds its value")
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

impl<T: Abandoned> Eq for SlotTx<T> {}

impl<T: Abandoned> Hash for SlotTx<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        Arc::as_ptr(&self.slot).hash(state);
        self.generation.hash(state);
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
    /// How long [`Call::wait`] looks for the result before it sleeps, on
    /// top of its few looks (DX12009).
    spin: Duration,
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
            spin: Duration::ZERO,
        }
    }

    /// Sets how long [`Call::wait`] keeps looking for the result before the
    /// thread sleeps. The default is zero: it looks a few times, then sleeps
    /// until the result's sender wakes it. A caller whose results come within
    /// microseconds, on a processor it need not share, may spend the
    /// processor's time looking instead of being woken. A result that comes
    /// while the caller looks wakes nobody.
    ///
    /// Only [`Call::wait`] looks for this long: [`Call::wait_timeout`] and
    /// `.await` do not, and neither do a subscription's
    /// [`recv`](crate::Subscription::recv) and
    /// [`recv_timeout`](crate::Subscription::recv_timeout).
    pub fn spin(mut self, time: Duration) -> Call<T> {
        self.spin = time;
        self
    }

    /// Whether the result has arrived.
    pub fn is_ready(&self) -> bool {
        self.slot.as_ref().is_none_or(|slot| slot.is_ready())
    }

    /// Blocks the calling thread until the result arrives.
    ///
    /// It looks a few times first, and for as long as [`Call::spin`] said,
    /// then registers the thread with the slot and parks until the value's
    /// sender wakes it.
    pub fn wait(mut self) -> T {
        let slot = self.slot.take().expect(OVER);
        for _ in 0..SPINS {
            if slot.is_ready() {
                break;
            }
            std::hint::spin_loop();
        }
        if !self.spin.is_zero() && !slot.is_ready() {
            let start = Instant::now();
            while !slot.is_ready() && start.elapsed() < self.spin {
                std::hint::spin_loop();
            }
        }
        slot.cell.wait();
        let value = slot.take();
        (self.keep)(slot);
        value
    }

    /// Blocks until the result arrives or `timeout` has passed. On a timeout
    /// the call is handed back and can be waited on again.
    pub fn wait_timeout(mut self, timeout: Duration) -> Result<T, Call<T>> {
        let deadline = Instant::now() + timeout;
        let slot = self.slot.take().expect(OVER);
        if slot.cell.register(Waiter::Thread(std::thread::current())) {
            // Only the cell ends the wait: an unpark meant for something else
            // makes the thread look and park again.
            while !slot.cell.is_signalled() {
                let now = Instant::now();
                if now >= deadline {
                    // The value may have come as the time ran out.
                    if slot.cell.cancel() {
                        break;
                    }
                    self.slot = Some(slot);
                    return Err(self);
                }
                std::thread::park_timeout(deadline - now);
            }
        }
        let value = slot.take();
        (self.keep)(slot);
        Ok(value)
    }
}

#[cfg(test)]
impl<T: Send + 'static> Call<T> {
    /// Tells, from any thread, whether the caller sleeps on this call or is
    /// about to: a waiter is registered with the slot, and no value has
    /// come. A value given only once this is true wakes that waiter, however
    /// slow the machine is.
    pub(crate) fn sleeping(&self) -> impl Fn() -> bool + Send + 'static {
        let slot = Arc::clone(self.slot.as_ref().expect(OVER));
        move || slot.cell.has_waiter()
    }
}

impl<T> Future for Call<T> {
    type Output = T;

    /// # Panics
    ///
    /// If polled again after it has returned the result.
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let slot = self.slot.take().expect(OVER);
        // A waker that wakes the same task as the one registered at the last
        // poll is not cloned again; another one takes its place.
        if !slot.is_ready() && slot.cell.register_waker(cx.waker()) {
            self.slot = Some(slot);
            return Poll::Pending;
        }
        let value = slot.take();
        (self.keep)(slot);
        Poll::Ready(value)
    }
}

impl<T> Drop for Call<T> {
    /// A call dropped before it took its result ends its use of the slot, so
    /// that the result, if it still comes, is dropped by its sender.
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            let left = slot.end();
            drop(left);
            (self.keep)(slot);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Wake, Waker};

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

    /// The waiters this thread has woken so far.
    fn wakes_here() -> u64 {
        WAKES.with(std::cell::Cell::get)
    }

    #[test]
    fn values_that_nobody_sleeps_on_wake_nobody() {
        const CALLS: u64 = 100_000;
        let (send, receive) = std::sync::mpsc::channel::<(u64, SlotTx<u64>)>();
        let answerer = std::thread::spawn(move || {
            for (id, tx) in receive {
                tx.fill(id);
            }
            wakes_here()
        });
        for id in 0..CALLS {
            let (tx, call) = pair::<u64>();
            send.send((id, tx)).unwrap();
            // The caller looks until the value has come, and never sleeps.
            while !call.is_ready() {
                std::hint::spin_loop();
            }
            assert_eq!(call.wait(), id);
        }
        drop(send);
        assert_eq!(
            answerer.join().unwrap(),
            0,
            "no caller slept, so none was woken"
        );
    }

    #[test]
    fn each_caller_that_sleeps_is_woken_once() {
        const CALLS: u64 = 1_000;
        let (send, receive) = std::sync::mpsc::channel::<(u64, SlotTx<u64>)>();
        let answerer = std::thread::spawn(move || {
            for (id, tx) in receive {
                // Answers only once the caller sleeps on the slot.
                while !tx.slot.cell.has_waiter() {
                    std::thread::yield_now();
                }
                if id.is_multiple_of(2) {
                    tx.fill(id);
                } else {
                    drop(tx);
                }
            }
            wakes_here()
        });
        for id in 0..CALLS {
            let (tx, call) = pair::<u64>();
            send.send((id, tx)).unwrap();
            let expected = if id.is_multiple_of(2) { id } else { u64::MAX };
            assert_eq!(call.wait(), expected);
        }
        drop(send);
        assert_eq!(
            answerer.join().unwrap(),
            CALLS,
            "one wake-up for each sleeper"
        );
        // A task: woken once for each poll that left its waker, and never for
        // a value that came before it was polled.
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let before = wakes_here();
        for id in 0..CALLS {
            let (tx, mut call) = pair::<u64>();
            if id.is_multiple_of(2) {
                assert!(Pin::new(&mut call).poll(&mut cx).is_pending());
            }
            tx.fill(id);
            assert_eq!(Pin::new(&mut call).poll(&mut cx), Poll::Ready(id));
        }
        assert_eq!(wakes_here() - before, CALLS / 2);
        assert_eq!(count.0.load(Ordering::SeqCst) as u64, CALLS / 2);
    }

    #[test]
    fn a_wait_that_times_out_leaves_no_waiter_behind_and_can_wait_again() {
        let (tx, call) = pair::<u32>();
        let call = call
            .wait_timeout(Duration::from_millis(5))
            .expect_err("nothing yet");
        let slot = call.slot.as_ref().unwrap().clone();
        assert!(
            !slot.cell.has_waiter(),
            "the timed-out wait took its thread back"
        );
        let before = wakes_here();
        tx.fill(3);
        assert_eq!(wakes_here(), before, "so the value wakes nobody");
        assert_eq!(call.wait_timeout(Duration::from_secs(5)).ok(), Some(3));
        // A wait that times out while the value comes still takes it.
        let (tx, call) = pair::<u32>();
        let filler = std::thread::spawn(move || {
            while !tx.slot.cell.has_waiter() {
                std::thread::yield_now();
            }
            tx.fill(4);
        });
        let mut call = call;
        let value = loop {
            match call.wait_timeout(Duration::from_micros(50)) {
                Ok(value) => break value,
                Err(back) => call = back,
            }
        };
        assert_eq!(value, 4);
        filler.join().unwrap();
    }

    #[test]
    fn a_wait_that_does_not_spin_sleeps_and_is_woken_once() {
        let (tx, call) = pair::<u32>();
        assert!(call.spin.is_zero(), "a call does not spin unless told to");
        let filler = std::thread::spawn(move || {
            // The caller sleeps on the slot long before this ends.
            let start = Instant::now();
            while !tx.slot.cell.has_waiter() {
                assert!(
                    start.elapsed() < Duration::from_secs(20),
                    "the caller never slept"
                );
                std::thread::yield_now();
            }
            tx.fill(5);
            wakes_here()
        });
        assert_eq!(call.wait(), 5);
        assert_eq!(filler.join().unwrap(), 1, "it slept, and was woken");
    }

    #[test]
    fn a_wait_that_spins_takes_a_value_that_comes_meanwhile_without_sleeping() {
        let (tx, call) = pair::<u32>();
        let slot = call.slot.as_ref().unwrap().clone();
        let call = call.spin(Duration::from_secs(20));
        let filler = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            assert!(!tx.slot.cell.has_waiter(), "the caller is still looking");
            tx.fill(6);
            wakes_here()
        });
        let start = Instant::now();
        assert_eq!(call.wait(), 6);
        assert!(start.elapsed() < Duration::from_secs(20));
        assert_eq!(filler.join().unwrap(), 0, "nobody slept, so none was woken");
        assert!(!slot.cell.has_waiter() && !slot.is_ready());
    }

    #[test]
    fn a_slot_whose_call_ends_on_another_thread_goes_back_to_the_thread_that_made_it() {
        IDLE.with(|slots| slots.borrow_mut().clear());
        let (tx, call) = pair::<u32>();
        let slot = call.slot_ptr();
        tx.fill(1);
        drop(tx);
        assert_eq!(std::thread::spawn(move || call.wait()).join().unwrap(), 1);
        let (tx, call) = pair::<u32>();
        assert_eq!(call.slot_ptr(), slot, "the waiting thread sent it back");
        std::thread::spawn(move || drop(call)).join().unwrap();
        drop(tx);
        let (tx, mut call) = pair::<u32>();
        assert_eq!(call.slot_ptr(), slot, "and so did a thread that dropped it");
        let other = std::thread::spawn(move || {
            let waker = Waker::from(Arc::new(Count(AtomicUsize::new(0))));
            let mut cx = Context::from_waker(&waker);
            assert!(Pin::new(&mut call).poll(&mut cx).is_pending());
            call
        });
        let mut call = other.join().unwrap();
        tx.fill(2);
        let waker = Waker::from(Arc::new(Count(AtomicUsize::new(0))));
        let mut cx = Context::from_waker(&waker);
        assert_eq!(Pin::new(&mut call).poll(&mut cx), Poll::Ready(2));
        assert_eq!(
            idle_slots(),
            1,
            "a call that ends at home keeps its slot here"
        );
        drop(tx);
    }

    #[test]
    fn slots_sent_back_beyond_those_a_thread_keeps_are_let_go() {
        // On a thread of its own, so that every slot it makes is new.
        std::thread::spawn(|| {
            let (txs, calls): (Vec<SlotTx<u32>>, Vec<Call<u32>>) =
                (0..IDLE_SLOTS + 2).map(|_| pair::<u32>()).unzip();
            // Weak handles keep the memory of a slot that is let go from
            // being taken by a new one.
            let made: Vec<_> = calls
                .iter()
                .map(|call| Arc::downgrade(call.slot.as_ref().unwrap()))
                .collect();
            for tx in &txs {
                tx.fill(7);
            }
            drop(txs);
            std::thread::spawn(move || {
                for call in calls {
                    assert_eq!(call.wait(), 7);
                }
            })
            .join()
            .unwrap();
            let kept = made.iter().filter(|slot| slot.strong_count() > 0).count();
            assert_eq!(
                kept, IDLE_SLOTS,
                "as many came back as the thread keeps, and the rest were let go"
            );
            let again: Vec<Call<u32>> = (0..IDLE_SLOTS + 2).map(|_| pair::<u32>().1).collect();
            let used_again = again
                .iter()
                .filter(|call| {
                    let slot = Arc::downgrade(call.slot.as_ref().unwrap());
                    made.iter().any(|made| made.ptr_eq(&slot))
                })
                .count();
            assert_eq!(used_again, IDLE_SLOTS, "and those were used again");
        })
        .join()
        .unwrap();
    }

    #[test]
    fn a_slot_whose_thread_has_ended_is_let_go_by_the_thread_that_ends_its_call() {
        let (tx, call) = std::thread::spawn(pair::<u32>).join().unwrap();
        let slot = Arc::downgrade(call.slot.as_ref().unwrap());
        let idle_before = idle_slots();
        tx.fill(3);
        drop(tx);
        assert_eq!(call.wait(), 3);
        assert!(slot.upgrade().is_none(), "nobody is left to use it again");
        assert_eq!(idle_slots(), idle_before, "nor is it kept here");
    }
}
