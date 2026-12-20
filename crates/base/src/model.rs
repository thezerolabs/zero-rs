//! Models of the two queues and of the wait cell under loom.
//!
//! loom runs the body of a model once for every order in which its threads
//! can take their steps, and with every value a load may return under the
//! ordering it asks for. It reports a slot that two threads touch at once,
//! a thread that waits for good, and a value that is never dropped. The
//! queues and the cell are the code of `crate::mpsc`, `crate::spsc` and
//! `crate::wait_cell` itself: built with `--cfg loom`, `crate::sync` gives
//! them loom's atomics, cells, threads and parking.
//!
//! The models are built and run by nothing but this command, from the root
//! of the repository:
//!
//! ```text
//! RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=3 \
//!   cargo test -p zero-rs-base --lib --release --target-dir target/loom -- model::
//! ```
//!
//! The flag changes how every crate is built, so the models are built into
//! a directory of their own, apart from every other build.
//!
//! `LOOM_MAX_PREEMPTIONS` bounds how often a schedule may take a thread off
//! the processor while it could still run. Three is what a model uses when
//! the variable is not set.

use std::task::{Wake, Waker};

use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering, fence};
use loom::sync::{Arc, Mutex};
use loom::thread;

use crate::wait_cell::{WaitCell, Waiter};
use crate::{mpsc, spsc};

/// Runs `body` under every schedule within the bound on preemptions.
fn check(body: impl Fn() + Send + Sync + 'static) {
    let mut model = loom::model::Builder::new();
    if model.preemption_bound.is_none() {
        model.preemption_bound = Some(3);
    }
    model.check(body);
}

/// A value that loom counts: a model in which one of these is never dropped
/// fails.
fn counted(n: usize) -> Arc<usize> {
    Arc::new(n)
}

// ---- the queue of many producers

/// One below 2^32: the positions of a queue started there cross 2^32 with
/// its second value, where positions of 32 bits would wrap.
const BELOW_2_TO_THE_32: u64 = (1 << 32) - 1;

/// A queue of many producers whose positions start at `start`. At 0 it is
/// the queue that `mpsc::channel` makes, through that function.
fn queue_from<T>(capacity: usize, start: u64) -> (mpsc::Sender<T>, mpsc::Receiver<T>) {
    if start == 0 {
        mpsc::channel(capacity)
    } else {
        mpsc::channel_starting_at(capacity, start)
    }
}

#[test]
fn what_the_queue_takes_from_two_producers_arrives_once_and_in_the_order_of_each() {
    two_producers(0);
}

#[test]
fn what_the_queue_takes_from_two_producers_across_2_to_the_32_arrives_once_and_in_order() {
    two_producers(BELOW_2_TO_THE_32);
}

fn two_producers(start: u64) {
    check(move || {
        // Two slots for four values, so that a producer can find the queue
        // full and a slot can be used a second time. Nobody tries again in a
        // loop: a model has to end whatever order its threads run in.
        let (tx, mut rx) = queue_from(2, start);
        let producers: Vec<_> = (0..2)
            .map(|producer| {
                let tx = tx.clone();
                thread::spawn(move || {
                    // Which of its two values the queue took. One that is
                    // handed back is dropped here.
                    let mut taken = Vec::new();
                    for n in 0..2 {
                        if tx.push(counted(producer * 10 + n)).is_ok() {
                            taken.push(n);
                        }
                    }
                    taken
                })
            })
            .collect();
        drop(tx);
        let mut seen = [Vec::new(), Vec::new()];
        // Twice while the producers run, so that slots come free under them.
        for _ in 0..2 {
            if let Some(value) = rx.pop() {
                seen[*value / 10].push(*value % 10);
            }
        }
        let taken: Vec<Vec<usize>> = producers
            .into_iter()
            .map(|producer| producer.join().unwrap())
            .collect();
        while let Some(value) = rx.pop() {
            seen[*value / 10].push(*value % 10);
        }
        assert!(rx.is_closed());
        for producer in 0..2 {
            assert_eq!(
                seen[producer], taken[producer],
                "what the queue took from a producer is what arrives, in its order"
            );
        }
    });
}

#[test]
fn a_queue_dropped_with_values_in_it_drops_them() {
    check(|| {
        let (tx, mut rx) = mpsc::channel(4);
        let producer = {
            let tx = tx.clone();
            thread::spawn(move || {
                assert!(tx.push(counted(1)).is_ok());
                assert!(tx.push(counted(2)).is_ok());
            })
        };
        assert!(tx.push(counted(3)).is_ok());
        // Whatever has arrived by now is taken; the rest stays in the queue
        // until both ends are gone.
        drop(rx.pop());
        producer.join().unwrap();
    });
}

#[test]
fn a_close_hands_over_every_value_that_was_taken_and_no_other() {
    a_close_beside_a_producer(0);
}

#[test]
fn a_close_across_2_to_the_32_hands_over_every_value_that_was_taken_and_no_other() {
    a_close_beside_a_producer(BELOW_2_TO_THE_32);
}

fn a_close_beside_a_producer(start: u64) {
    check(move || {
        let (tx, mut rx) = queue_from(2, start);
        let accepted = Arc::new(AtomicUsize::new(0));
        let producer = {
            let accepted = accepted.clone();
            thread::spawn(move || {
                for n in 0..2 {
                    // A value that is handed back is dropped here, which is
                    // the sender seeing it again.
                    if tx.push(counted(n)).is_ok() {
                        accepted.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
        };
        let mut seen = Vec::new();
        if let Some(value) = rx.pop() {
            seen.push(*value);
        }
        rx.close(|value| seen.push(*value));
        assert!(rx.pop().is_none(), "a closed queue is empty for good");
        producer.join().unwrap();
        assert!(rx.pop().is_none(), "nothing gets into a closed queue");
        // Every push that was taken is a value seen here, in order.
        assert_eq!(seen.len(), accepted.load(Ordering::Relaxed));
        assert!(seen.iter().copied().eq(0..seen.len()));
    });
}

#[test]
fn a_close_drain_and_reopen_keeps_pre_close_values_out_of_post_reopen_pops() {
    close_drain_and_reopen(0);
}

#[test]
fn a_close_drain_and_reopen_across_2_to_the_32_keeps_pre_close_values_out() {
    close_drain_and_reopen(BELOW_2_TO_THE_32);
}

fn close_drain_and_reopen(start: u64) {
    check(move || {
        let (tx, mut rx) = queue_from(2, start);
        // Pushed before `close`: must be drained by `close`, never popped after `reopen`.
        assert!(tx.push(counted(0)).is_ok());
        // Concurrent producer: may succeed before `close`, see `CLOSED` and be
        // refused, or stall before the CAS and succeed after `reopen`.
        let producer = {
            let tx = tx.clone();
            thread::spawn(move || tx.push(counted(1)).is_ok())
        };
        let mut drained = Vec::new();
        rx.close(|value| drained.push(*value));
        assert!(rx.pop().is_none(), "a closed queue is drained empty");
        rx.reopen();
        let accepted = producer.join().unwrap();
        let mut after = Vec::new();
        while let Some(value) = rx.pop() {
            after.push(*value);
        }
        assert_eq!(drained.first().copied(), Some(0));
        assert!(
            !after.contains(&0),
            "value pushed before close appeared after reopen"
        );
        let seen_one =
            drained.iter().filter(|&&v| v == 1).count() + after.iter().filter(|&&v| v == 1).count();
        assert_eq!(
            seen_one,
            usize::from(accepted),
            "concurrent push must arrive exactly once if accepted"
        );
        assert!(tx.push(counted(2)).is_ok(), "push succeeds after reopen");
        assert_eq!(rx.pop().map(|v| *v), Some(2));
        assert_eq!(tx.len(), 0);
        assert_eq!(tx.pushed(), tx.taken());
    });
}

#[test]
fn a_sender_that_saw_closed_is_refused_and_after_reopen_is_accepted() {
    reopen_beside_two_producers(0);
}

#[test]
fn a_sender_that_saw_closed_across_2_to_the_32_is_accepted_after_reopen() {
    reopen_beside_two_producers(BELOW_2_TO_THE_32);
}

fn reopen_beside_two_producers(start: u64) {
    check(move || {
        let (tx, mut rx) = queue_from(2, start);
        assert!(tx.push(counted(0)).is_ok());
        let mut drained = Vec::new();
        rx.close(|value| drained.push(*value));
        assert_eq!(drained, [0]);
        assert!(tx.is_closed());
        assert!(tx.push(counted(99)).is_err(), "closed queue refuses push");

        let producers: Vec<_> = (0..2)
            .map(|id| {
                let tx = tx.clone();
                thread::spawn(move || tx.push(counted(10 + id)).is_ok())
            })
            .collect();
        rx.reopen();
        let accepted: Vec<bool> = producers
            .into_iter()
            .map(|producer| producer.join().unwrap())
            .collect();
        let mut after = Vec::new();
        while let Some(value) = rx.pop() {
            after.push(*value);
        }
        assert!(!after.contains(&0));
        assert!(!after.contains(&99));
        for (id, &ok) in accepted.iter().enumerate() {
            assert_eq!(after.contains(&(10 + id)), ok);
        }
        assert_eq!(
            after.len(),
            accepted.iter().filter(|&&ok| ok).count(),
            "no duplicates after reopen"
        );
        // The sender that was refused while closed succeeds once reopened.
        assert!(tx.push(counted(20)).is_ok());
        assert_eq!(rx.pop().map(|v| *v), Some(20));
    });
}

#[test]
fn len_never_reads_the_receiver_ahead_of_the_producers_across_close_and_reopen() {
    check(|| {
        let (tx, mut rx) = mpsc::channel(2);
        assert!(tx.push(1usize).is_ok());
        let reader = {
            let tx = tx.clone();
            thread::spawn(move || tx.positions())
        };
        rx.close(|value| assert_eq!(value, 1));
        rx.reopen();
        assert!(tx.push(2usize).is_ok());
        assert_eq!(rx.pop(), Some(2));
        let (head, tail) = reader.join().unwrap();
        assert!(
            head <= tail,
            "the receiver's position read, {head}, is past the producers' position read, {tail}"
        );
        // Two total values are pushed across close and reopen, so a reader that
        // read `head = 0` before the close and `tail = 2` after the second push
        // may observe a difference of up to 2.
        assert!(
            tail - head <= 2,
            "{} counted across two values",
            tail - head
        );
        assert_eq!(tx.len(), 0);
    });
}

// ---- what a sender reads to tell how many values wait

/// A producer pushes one value and the consumer, the model's own thread,
/// pops it, while a third thread reads the two positions with `read`. A
/// receiver's position read past the producers' one would wrap the count
/// of `len` around to a full queue, although no more than one value was
/// ever in it.
///
/// The consumer pops only once the producer is joined, so that the pop
/// finds the value and moves the receiver's position in every schedule: a
/// pop that may come first finds nothing, and loom, which keeps the last
/// access of each atomic only, then never runs the push before it, because
/// the push's own loads hide the pop's.
fn the_positions_read_beside_a_push_and_a_pop(read: fn(&mpsc::Sender<usize>) -> (u64, u64)) {
    check(move || {
        let (tx, mut rx) = mpsc::channel(2);
        let reader = {
            let tx = tx.clone();
            thread::spawn(move || read(&tx))
        };
        let producer = {
            let tx = tx.clone();
            thread::spawn(move || assert!(tx.push(1).is_ok(), "the queue has room"))
        };
        producer.join().unwrap();
        assert_eq!(rx.pop(), Some(1));
        let (head, tail) = reader.join().unwrap();
        assert!(
            head <= tail,
            "the receiver's position read, {head}, is past the producers' position read, {tail}"
        );
        // Nothing waited at the first read, and one value was pushed.
        assert!(tail - head <= 1, "{} counted for one value", tail - head);
        // This thread has joined every thread that pushed and made every
        // pop itself: the count is exact.
        assert_eq!(tx.len(), 0);
    });
}

#[test]
fn len_never_reads_the_receiver_ahead_of_the_producers_and_is_exact_once_they_are_joined() {
    the_positions_read_beside_a_push_and_a_pop(mpsc::Sender::positions);
}

/// The same with the reads `len` made before it read the receiver's
/// position first: a push and a pop between the producers' position and
/// the receiver's put the receiver's past it. This is what shows that the
/// model above can fail.
#[test]
#[should_panic(expected = "is past the producers' position read")]
fn with_the_producers_position_read_first_the_receivers_can_be_read_past_it() {
    the_positions_read_beside_a_push_and_a_pop(mpsc::Sender::positions_read_producers_first);
}

// ---- the queue of many producers, with a consumer that sleeps
//
// The partition thread sleeps when it has nothing to do, and a sender wakes
// it after it has queued a request. The steps of the two are the ones in
// `crates/runtime`: the end of the loop of `Partition::run` in
// `src/partition.rs`, and `PartShared::wake` in `src/shared.rs`. They are
// written out again here, over the queue itself, because they are private
// to that crate and tied to its threads and bells. If they change there,
// they have to change here.

/// The thread is awake, or about to be.
const AWAKE: u8 = 0;
/// It sleeps where an unpark wakes it.
const PARKED: u8 = 1;
/// It sleeps where only its bell wakes it.
const IN_RING: u8 = 2;
/// It sleeps in its resident's poller (or in a ring watching that poller's
/// descriptor without a bell), where its resident waker wakes it.
const IN_POLL: u8 = 3;

/// Wakes a sleeping consumer without issuing the `SeqCst` fence: only for a
/// caller that already issued one fence after queueing a batch (mirroring
/// `PartShared::wake_if_sleeping`).
fn wake_if_sleeping(
    sleeping: &AtomicU8,
    consumer: &thread::Thread,
    resident_waker: Option<&Mutex<Option<Arc<AtomicBool>>>>,
) {
    match sleeping.load(Ordering::Relaxed) {
        PARKED => consumer.unpark(),
        IN_RING
            if sleeping
                .compare_exchange(IN_RING, AWAKE, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok() =>
        {
            consumer.unpark();
        }
        IN_POLL
            if sleeping
                .compare_exchange(IN_POLL, AWAKE, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok() =>
        {
            if let Some(slot) = resident_waker {
                let waker = slot.lock().unwrap().clone();
                if let Some(pending) = waker {
                    pending.store(true, Ordering::Release);
                }
            }
            consumer.unpark();
        }
        _ => {}
    }
}

/// What a sender does after it has queued, given how the consumer says it
/// sleeps. The bell of a thread that sleeps in its log (or the resident waker
/// of a thread that sleeps in its poller) is signaled by the one sender that
/// takes the thread out of that sleep; the others see it awake.
fn wake(
    sleeping: &AtomicU8,
    consumer: &thread::Thread,
    resident_waker: Option<&Mutex<Option<Arc<AtomicBool>>>>,
    fenced: bool,
) {
    if fenced {
        fence(Ordering::SeqCst);
    }
    wake_if_sleeping(sleeping, consumer, resident_waker);
}

/// What the consumer does when it has found nothing to do. The sleep has no
/// time limit here, so a wake-up that is lost leaves the thread asleep for
/// good, and loom reports the deadlock.
fn sleep_until_woken<T>(
    sleeping: &AtomicU8,
    rx: &mpsc::Receiver<T>,
    waker_pending: Option<&AtomicBool>,
    how: u8,
    fenced: bool,
) {
    sleeping.store(how, Ordering::SeqCst);
    if fenced {
        fence(Ordering::SeqCst);
    }
    let woken = waker_pending.is_some_and(|pending| pending.swap(false, Ordering::AcqRel));
    if rx.is_empty() && !woken {
        thread::park();
        if let Some(pending) = waker_pending {
            pending.store(false, Ordering::Release);
        }
    }
    sleeping.store(AWAKE, Ordering::SeqCst);
}

/// Two senders each queue one request and wake the consumer, which sleeps
/// in the way `how` whenever it finds its queue empty, until it has both.
/// When `how == IN_POLL`, sender 0 uses `wake` and sender 1 exercises the
/// batch-fence path (`fence(SeqCst)` followed by `wake_if_sleeping`) when
/// `fenced` is true.
fn two_senders_and_a_consumer_that_sleeps(how: u8, fenced: bool) {
    check(move || {
        let (tx, mut rx) = mpsc::channel(2);
        let sleeping = Arc::new(AtomicU8::new(AWAKE));
        let waker_pending = (how == IN_POLL).then(|| Arc::new(AtomicBool::new(false)));
        let resident_waker = waker_pending
            .as_ref()
            .map(|pending| Arc::new(Mutex::new(Some(pending.clone()))));
        // The consumer is the thread of the model itself, and it waits for
        // nothing but its sleep: it joins no sender. A sender's unpark can
        // come after the sleep it was meant for, and loom would let it end
        // a join.
        let consumer = thread::current();
        for n in 0..2 {
            let tx = tx.clone();
            let sleeping = sleeping.clone();
            let consumer = consumer.clone();
            let resident_waker = resident_waker.clone();
            thread::spawn(move || {
                assert!(tx.push(counted(n)).is_ok(), "the queue has room for both");
                if how == IN_POLL && n == 1 {
                    if fenced {
                        fence(Ordering::SeqCst);
                    }
                    wake_if_sleeping(&sleeping, &consumer, resident_waker.as_deref());
                } else {
                    wake(&sleeping, &consumer, resident_waker.as_deref(), fenced);
                }
            });
        }
        drop(tx);
        let mut got = 0;
        while got < 2 {
            while rx.pop().is_some() {
                got += 1;
            }
            if got < 2 {
                sleep_until_woken(&sleeping, &rx, waker_pending.as_deref(), how, fenced);
            }
        }
    });
}

#[test]
fn a_parked_consumer_is_always_woken_for_a_request() {
    two_senders_and_a_consumer_that_sleeps(PARKED, true);
}

#[test]
fn a_consumer_asleep_in_its_log_is_always_woken_for_a_request() {
    two_senders_and_a_consumer_that_sleeps(IN_RING, true);
}

#[test]
fn a_consumer_asleep_in_its_poller_is_always_woken_for_a_request() {
    two_senders_and_a_consumer_that_sleeps(IN_POLL, true);
}

/// The same steps without the two fences, and nothing else changed: the
/// consumer can then miss the request while the sender misses the sleep.
/// This is what shows that the two models above can fail.
#[test]
#[should_panic(expected = "deadlock")]
fn without_the_fences_a_request_can_be_left_with_a_sleeping_consumer() {
    two_senders_and_a_consumer_that_sleeps(PARKED, false);
}

/// The same `IN_POLL` steps without the fences: dropping them allows a lost
/// wake-up and deadlock, proving the third-arm model catches the bug.
#[test]
#[should_panic(expected = "deadlock")]
fn without_the_fences_a_poller_consumer_can_miss_a_request() {
    two_senders_and_a_consumer_that_sleeps(IN_POLL, false);
}

// ---- the queue of one producer

#[test]
fn every_value_of_one_producer_arrives_once_and_in_order() {
    check(|| {
        // Two slots for three values, so that the producer finds the queue
        // full and a slot is used a second time.
        let (mut tx, mut rx) = spsc::channel(2);
        let producer = thread::spawn(move || {
            for n in 0..3 {
                let mut value = counted(n);
                while let Err(back) = tx.push(value) {
                    value = back;
                    thread::yield_now();
                }
            }
            tx
        });
        let mut next = 0;
        while next < 3 {
            match rx.pop() {
                Some(value) => {
                    assert_eq!(*value, next);
                    next += 1;
                }
                None => thread::yield_now(),
            }
        }
        assert!(rx.pop().is_none());
        let tx = producer.join().unwrap();
        assert!(!rx.is_closed() && !tx.is_closed());
        drop(tx);
        assert!(rx.is_closed());
    });
}

#[test]
fn a_ring_dropped_with_values_in_it_drops_them() {
    check(|| {
        let (mut tx, mut rx) = spsc::channel(2);
        let producer = thread::spawn(move || {
            assert!(tx.push(counted(1)).is_ok());
            assert!(tx.push(counted(2)).is_ok());
        });
        // Whatever has arrived by now is taken; the rest stays in the ring
        // until both ends are gone.
        drop(rx.pop());
        drop(rx);
        producer.join().unwrap();
    });
}

// ---- the cell a waiter waits on
//
// The reply slot and the subscription stream of `crates/runtime` keep what
// is waited for under a mutex of their own, signal the cell while they hold
// it, and wake the waiter the signal hands back once they have let it go.
// Where a model needs those steps they are written out again here, over the
// cell itself, as `src/slot.rs` and `src/stream.rs` take them, because those
// are private to that crate. If they change there, they have to change here.
//
// loom has no `park_timeout`, so a wait that ends on a timeout is modelled
// by its last step, `WaitCell::cancel`, and not by the park before it.

/// A waker that counts its wake-ups. It holds a value that loom counts, so a
/// waker that is never dropped makes the model fail.
struct Counted(Arc<AtomicUsize>);

impl Wake for Counted {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// A waker, and the count of its wake-ups.
fn counted_waker() -> (Waker, Arc<AtomicUsize>) {
    let woken = Arc::new(AtomicUsize::new(0));
    let waker = Waker::from(std::sync::Arc::new(Counted(woken.clone())));
    (waker, woken)
}

/// Wakes what a signal handed back. Returns whether there was a waiter.
fn wake_taken(waiter: Option<Waiter>) -> bool {
    match waiter {
        Some(waiter) => {
            waiter.wake();
            true
        }
        None => false,
    }
}

#[test]
fn a_thread_that_registers_and_sleeps_is_woken_by_the_signal_and_sees_what_came_before_it() {
    check(|| {
        let cell = Arc::new(WaitCell::new());
        let value = Arc::new(AtomicUsize::new(0));
        // The signal comes before the registration, in the middle of it, or
        // after it, as loom chooses.
        let waiter = {
            let (cell, value) = (cell.clone(), value.clone());
            thread::spawn(move || {
                cell.wait();
                value.load(Ordering::Relaxed)
            })
        };
        value.store(7, Ordering::Relaxed);
        wake_taken(cell.signal());
        assert_eq!(waiter.join().unwrap(), 7);
    });
}

#[test]
fn a_signal_before_the_waiter_registers_wakes_nobody_and_the_waiter_does_not_sleep() {
    check(|| {
        let cell = Arc::new(WaitCell::new());
        let signaller = {
            let cell = cell.clone();
            thread::spawn(move || wake_taken(cell.signal()))
        };
        assert!(!signaller.join().unwrap(), "nobody was registered");
        let (waker, woken) = counted_waker();
        assert!(!cell.register_waker(&waker));
        drop(waker);
        cell.wait();
        assert_eq!(woken.load(Ordering::Relaxed), 0);
    });
}

/// What the stream does with an item: queues it and signals while it holds
/// the lock, and wakes the waiter once it has let the lock go.
fn offer(items: &Mutex<Vec<usize>>, cell: &WaitCell, item: usize) {
    let waiter = {
        let mut items = items.lock().unwrap();
        items.push(item);
        cell.signal()
    };
    wake_taken(waiter);
}

#[test]
fn every_item_of_two_producers_reaches_a_consumer_that_waits_between_them() {
    check(|| {
        let items = Arc::new(Mutex::new(Vec::new()));
        let cell = Arc::new(WaitCell::new());
        // The consumer looks, waits when it finds nothing, and makes the cell
        // new before it looks again, as `Subscription::recv` does.
        let consumer = {
            let (items, cell) = (items.clone(), cell.clone());
            thread::spawn(move || {
                let mut got = Vec::new();
                loop {
                    got.append(&mut items.lock().unwrap());
                    if got.len() == 2 {
                        break;
                    }
                    cell.wait();
                    drop(cell.reset());
                }
                got.sort_unstable();
                got
            })
        };
        let producer = {
            let (items, cell) = (items.clone(), cell.clone());
            thread::spawn(move || offer(&items, &cell, 1))
        };
        offer(&items, &cell, 2);
        producer.join().unwrap();
        assert_eq!(consumer.join().unwrap(), [1, 2]);
    });
}

#[test]
fn two_signals_at_once_wake_a_registered_waker_once() {
    check(|| {
        let cell = Arc::new(WaitCell::new());
        let signallers: Vec<_> = (0..2)
            .map(|_| {
                let cell = cell.clone();
                thread::spawn(move || wake_taken(cell.signal()))
            })
            .collect();
        let (waker, woken) = counted_waker();
        let registered = cell.register_waker(&waker);
        drop(waker);
        let took: usize = signallers
            .into_iter()
            .map(|signaller| usize::from(signaller.join().unwrap()))
            .sum();
        assert_eq!(
            took,
            usize::from(registered),
            "a waker that stayed registered is taken by one signal, and no other is"
        );
        assert_eq!(woken.load(Ordering::Relaxed), took);
        assert!(cell.is_signalled() && !cell.has_waiter());
    });
}

#[test]
fn a_waiter_that_goes_away_as_the_signal_comes_is_woken_only_if_the_signal_took_it() {
    check(|| {
        let cell = Arc::new(WaitCell::new());
        let (waker, woken) = counted_waker();
        assert!(cell.register_waker(&waker));
        drop(waker);
        let signaller = {
            let cell = cell.clone();
            thread::spawn(move || wake_taken(cell.signal()))
        };
        let signalled = cell.cancel();
        let took = signaller.join().unwrap();
        assert!(
            !took || signalled,
            "a waiter that the signal took hears of it"
        );
        assert_eq!(woken.load(Ordering::Relaxed), usize::from(took));
        assert!(cell.is_signalled() && !cell.has_waiter());
        assert!(cell.reset().is_none());
        assert!(!cell.is_signalled());
    });
}

#[test]
fn a_waker_replaced_by_another_is_never_woken_in_its_place() {
    check(|| {
        let cell = Arc::new(WaitCell::new());
        let (first, first_woken) = counted_waker();
        let (second, second_woken) = counted_waker();
        assert!(cell.register_waker(&first));
        drop(first);
        let signaller = {
            let cell = cell.clone();
            thread::spawn(move || wake_taken(cell.signal()))
        };
        let registered = cell.register_waker(&second);
        drop(second);
        let took = signaller.join().unwrap();
        let first = first_woken.load(Ordering::Relaxed);
        let second = second_woken.load(Ordering::Relaxed);
        if registered {
            assert_eq!((first, second), (0, 1), "the second took the first's place");
        } else {
            // The signal came before the second registration was done: it
            // took the first waker, or found the cell busy and took nothing,
            // and the caller was told not to sleep.
            assert_eq!(second, 0);
            assert_eq!(first, usize::from(took));
        }
    });
}

/// What a caller is told when no sender gave a value: no real value is this.
const ABANDONED: usize = usize::MAX;

/// What a slot keeps under its mutex.
struct Inner {
    /// Which use of the slot this is.
    generation: u64,
    value: Option<usize>,
    /// The senders of this use that have not gone.
    senders: usize,
}

/// A reply slot as `crates/runtime` keeps one: under its mutex, the
/// generation of its present use, the value and the count of its senders;
/// beside it, the cell.
struct Slot {
    inner: Mutex<Inner>,
    cell: WaitCell,
    /// Whether the last sender to go without a value signals the cell. Only
    /// the model that must fail turns it off.
    signals_abandon: bool,
}

impl Slot {
    fn new() -> Slot {
        Slot {
            inner: Mutex::new(Inner {
                generation: 0,
                value: None,
                senders: 0,
            }),
            cell: WaitCell::new(),
            signals_abandon: true,
        }
    }

    /// A slot whose last sender leaves a mark but does not signal.
    fn without_the_signal_of_a_last_sender() -> Slot {
        Slot {
            signals_abandon: false,
            ..Slot::new()
        }
    }

    /// Starts a use of the slot, with one sender. Returns its generation.
    fn begin(&self) -> u64 {
        let mut inner = self.inner.lock().unwrap();
        inner.senders = 1;
        inner.value = None;
        inner.generation
    }

    /// A sender of the use `generation` gives its value. Only the first
    /// counts, and a use that is over takes none.
    fn fill(&self, generation: u64, value: usize) {
        let waiter = {
            let mut inner = self.inner.lock().unwrap();
            if inner.generation != generation || inner.value.is_some() {
                return;
            }
            inner.value = Some(value);
            self.cell.signal()
        };
        wake_taken(waiter);
    }

    /// Another sender of the use `generation`.
    fn add_sender(&self, generation: u64) {
        let mut inner = self.inner.lock().unwrap();
        if inner.generation == generation {
            inner.senders += 1;
        }
    }

    /// A sender of the use `generation` has gone. If it was the last and no
    /// value came, the caller is told that none is coming.
    fn sender_gone(&self, generation: u64) {
        let waiter = {
            let mut inner = self.inner.lock().unwrap();
            if inner.generation != generation {
                return;
            }
            inner.senders -= 1;
            if inner.senders > 0 || inner.value.is_some() {
                return;
            }
            inner.value = Some(ABANDONED);
            if !self.signals_abandon {
                return;
            }
            self.cell.signal()
        };
        wake_taken(waiter);
    }

    /// Ends the use, and hands back its value if it came: the caller took
    /// it, or went away.
    fn end(&self) -> Option<usize> {
        let mut inner = self.inner.lock().unwrap();
        inner.generation += 1;
        inner.senders = 0;
        drop(self.cell.reset());
        inner.value.take()
    }

    /// The caller waits for the value, then ends the use.
    fn wait(&self) -> usize {
        self.cell.wait();
        self.end()
            .expect("a slot that is signalled holds its value")
    }
}

/// A sender of one use of a slot, as `SlotTx` is: a clone is another sender
/// of the same use, and one that is dropped while the slot holds no value
/// tells the slot it has gone.
struct Tx {
    slot: Arc<Slot>,
    generation: u64,
}

impl Tx {
    fn new(slot: &Arc<Slot>) -> Tx {
        Tx {
            slot: slot.clone(),
            generation: slot.begin(),
        }
    }

    fn fill(&self, value: usize) {
        self.slot.fill(self.generation, value);
    }
}

impl Clone for Tx {
    fn clone(&self) -> Tx {
        self.slot.add_sender(self.generation);
        Tx {
            slot: self.slot.clone(),
            generation: self.generation,
        }
    }
}

impl Drop for Tx {
    fn drop(&mut self) {
        // A slot that is signalled is owed nothing more, as in the runtime.
        if !self.slot.cell.is_signalled() {
            self.slot.sender_gone(self.generation);
        }
    }
}

#[test]
fn a_slot_used_again_waits_for_its_own_value_whatever_the_last_sender_does_late() {
    check(|| {
        let slot = Arc::new(Slot::new());
        // The first call's sender gives a value and then tries again, which
        // may come once the slot is in its next use. Its wake-up may come
        // then too.
        let first = slot.begin();
        {
            let slot = slot.clone();
            thread::spawn(move || {
                slot.fill(first, 1);
                slot.fill(first, 9);
            });
        }
        assert_eq!(slot.wait(), 1);
        let second = slot.begin();
        {
            let slot = slot.clone();
            thread::spawn(move || slot.fill(second, 2));
        }
        assert_eq!(slot.wait(), 2, "the next call ends on its own value");
    });
}

#[test]
fn a_slot_whose_caller_went_away_takes_nothing_from_its_late_sender() {
    check(|| {
        let slot = Arc::new(Slot::new());
        let first = slot.begin();
        {
            let slot = slot.clone();
            thread::spawn(move || slot.fill(first, 1));
        }
        // The first caller polls once, then goes away, with or without its
        // value.
        let (waker, woken) = counted_waker();
        let _ = slot.cell.register_waker(&waker);
        drop(waker);
        let _ = slot.end();
        let second = slot.begin();
        {
            let slot = slot.clone();
            thread::spawn(move || slot.fill(second, 2));
        }
        assert_eq!(slot.wait(), 2);
        assert!(woken.load(Ordering::Relaxed) <= 1);
    });
}

#[test]
fn a_value_given_by_one_sender_is_never_replaced_by_the_leaving_of_another() {
    check(|| {
        let slot = Arc::new(Slot::new());
        let giver = Tx::new(&slot);
        let leaver = giver.clone();
        let giving = thread::spawn(move || {
            giver.fill(5);
            // The giver goes after its value, or before the leaver does.
        });
        let leaving = thread::spawn(move || drop(leaver));
        assert_eq!(slot.wait(), 5, "the caller gets the value and not the mark");
        giving.join().unwrap();
        leaving.join().unwrap();
    });
}

/// Two senders of one use, both of which go without a value, and a caller
/// that waits for the end of the use. Returns what the caller got, and what
/// the slot still held once the senders were gone. Each sender counts itself
/// before it goes, and the caller checks the count when it wakes: it is not
/// woken before the last of them has gone.
fn two_senders_that_both_leave(slot: Slot) -> (usize, Option<usize>) {
    let slot = Arc::new(slot);
    let gone = Arc::new(AtomicUsize::new(0));
    let first = Tx::new(&slot);
    let second = first.clone();
    let leaving: Vec<_> = [first, second]
        .into_iter()
        .map(|sender| {
            let gone = gone.clone();
            thread::spawn(move || {
                gone.fetch_add(1, Ordering::Relaxed);
                drop(sender);
            })
        })
        .collect();
    let got = slot.wait();
    assert_eq!(
        gone.load(Ordering::Relaxed),
        2,
        "the caller is woken only once both senders have gone"
    );
    for leaver in leaving {
        leaver.join().unwrap();
    }
    (got, slot.end())
}

#[test]
fn a_caller_whose_senders_all_leave_without_a_value_is_told_so_only_after_the_last_of_them() {
    check(|| {
        // The use is over and nothing is left once the caller has the mark.
        assert_eq!(two_senders_that_both_leave(Slot::new()), (ABANDONED, None));
    });
}

#[test]
#[should_panic(expected = "deadlock")]
fn without_the_signal_of_the_last_sender_a_caller_waits_for_good() {
    check(|| {
        let slot = Slot::without_the_signal_of_a_last_sender();
        let _ = two_senders_that_both_leave(slot);
    });
}

#[test]
fn a_waker_replaced_as_the_last_sender_leaves_is_the_one_that_is_woken() {
    check(|| {
        let slot = Arc::new(Slot::new());
        let sender = Tx::new(&slot);
        let (first, first_woken) = counted_waker();
        let (second, second_woken) = counted_waker();
        // The caller polled once and registered a waker.
        assert!(slot.cell.register_waker(&first));
        drop(first);
        let leaving = thread::spawn(move || drop(sender));
        // It polls again, and its waker is another.
        let registered = slot.cell.register_waker(&second);
        drop(second);
        leaving.join().unwrap();
        let first = first_woken.load(Ordering::Relaxed);
        let second = second_woken.load(Ordering::Relaxed);
        if registered {
            assert_eq!((first, second), (0, 1), "the second took the first's place");
        } else {
            // The mark came before the second registration was done: the
            // signal took the first waker or found none, and the caller was
            // told not to sleep.
            assert_eq!(second, 0);
            assert!(first <= 1);
        }
        assert!(slot.cell.is_signalled());
        assert_eq!(slot.end(), Some(ABANDONED));
    });
}

/// What a sender of a use that is over does while the slot serves the next
/// call.
#[derive(Clone, Copy)]
enum Late {
    /// It is dropped.
    Dropped,
    /// It is cloned, and the clone is dropped.
    Cloned,
}

/// A sender of a call that is over is still alive when the slot begins the
/// next call, and its late step races the next call's sender, which gives a
/// value or leaves. The next call gets what its own sender did, once, and is
/// never told by the old sender that every sender has left.
fn an_old_sender_that_is_late(late: Late, next_gives: bool) {
    check(move || {
        let slot = Arc::new(Slot::new());
        let old = Tx::new(&slot);
        // The first caller goes away with no value, and the slot serves the
        // next call.
        let _ = slot.end();
        let next = Tx::new(&slot);
        let lingering = thread::spawn(move || match late {
            Late::Dropped => drop(old),
            Late::Cloned => {
                let clone = old.clone();
                drop(clone);
                drop(old);
            }
        });
        let own = thread::spawn(move || {
            if next_gives {
                next.fill(2);
            }
            // Otherwise it leaves as it goes out of scope.
        });
        let want = if next_gives { 2 } else { ABANDONED };
        assert_eq!(
            slot.wait(),
            want,
            "the next call ends on its own sender's doing"
        );
        lingering.join().unwrap();
        own.join().unwrap();
        assert!(slot.end().is_none(), "nothing came to the next call twice");
    });
}

#[test]
fn a_sender_of_a_call_that_is_over_dropped_late_does_not_end_the_next_call_before_its_value() {
    an_old_sender_that_is_late(Late::Dropped, true);
}

#[test]
fn a_sender_of_a_call_that_is_over_dropped_late_leaves_the_next_call_to_its_own_sender() {
    an_old_sender_that_is_late(Late::Dropped, false);
}

#[test]
fn a_sender_of_a_call_that_is_over_cloned_late_does_not_end_the_next_call_before_its_value() {
    an_old_sender_that_is_late(Late::Cloned, true);
}

#[test]
fn a_sender_of_a_call_that_is_over_cloned_late_does_not_keep_the_next_call_waiting_for_good() {
    an_old_sender_that_is_late(Late::Cloned, false);
}
