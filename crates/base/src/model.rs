//! Models of the two queues under loom.
//!
//! loom runs the body of a model once for every order in which its threads
//! can take their steps, and with every value a load may return under the
//! ordering it asks for. It reports a slot that two threads touch at once,
//! a thread that waits for good, and a value that is never dropped. The
//! queues are the code of `crate::mpsc` and `crate::spsc` itself: built
//! with `--cfg loom`, `crate::sync` gives them loom's atomics and cells.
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

use loom::sync::Arc;
use loom::sync::atomic::{AtomicU8, AtomicUsize, Ordering, fence};
use loom::thread;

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

#[test]
fn what_the_queue_takes_from_two_producers_arrives_once_and_in_the_order_of_each() {
    check(|| {
        // Two slots for four values, so that a producer can find the queue
        // full and a slot can be used a second time. Nobody tries again in a
        // loop: a model has to end whatever order its threads run in.
        let (tx, mut rx) = mpsc::channel(2);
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
    check(|| {
        let (tx, mut rx) = mpsc::channel(2);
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

/// What a sender does after it has queued, given how the consumer says it
/// sleeps. The bell of a thread that sleeps in its log is the unpark here:
/// one sender takes the thread out of that sleep, and only that one rings.
fn wake(sleeping: &AtomicU8, consumer: &thread::Thread, fenced: bool) {
    if fenced {
        fence(Ordering::SeqCst);
    }
    match sleeping.load(Ordering::Relaxed) {
        PARKED => consumer.unpark(),
        IN_RING
            if sleeping
                .compare_exchange(IN_RING, AWAKE, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok() =>
        {
            consumer.unpark();
        }
        _ => {}
    }
}

/// What the consumer does when it has found nothing to do. The sleep has no
/// time limit here, so a wake-up that is lost leaves the thread asleep for
/// good, and loom reports the deadlock.
fn sleep_until_woken<T>(sleeping: &AtomicU8, rx: &mpsc::Receiver<T>, how: u8, fenced: bool) {
    sleeping.store(how, Ordering::SeqCst);
    if fenced {
        fence(Ordering::SeqCst);
    }
    if rx.is_empty() {
        thread::park();
    }
    sleeping.store(AWAKE, Ordering::SeqCst);
}

/// Two senders each queue one request and wake the consumer, which sleeps
/// in the way `how` whenever it finds its queue empty, until it has both.
fn two_senders_and_a_consumer_that_sleeps(how: u8, fenced: bool) {
    check(move || {
        let (tx, mut rx) = mpsc::channel(2);
        let sleeping = Arc::new(AtomicU8::new(AWAKE));
        // The consumer is the thread of the model itself, and it waits for
        // nothing but its sleep: it joins no sender. A sender's unpark can
        // come after the sleep it was meant for, and loom would let it end
        // a join.
        let consumer = thread::current();
        for n in 0..2 {
            let tx = tx.clone();
            let sleeping = sleeping.clone();
            let consumer = consumer.clone();
            thread::spawn(move || {
                assert!(tx.push(counted(n)).is_ok(), "the queue has room for both");
                wake(&sleeping, &consumer, fenced);
            });
        }
        drop(tx);
        let mut got = 0;
        while got < 2 {
            while rx.pop().is_some() {
                got += 1;
            }
            if got < 2 {
                sleep_until_woken(&sleeping, &rx, how, fenced);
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

/// The same steps without the two fences, and nothing else changed: the
/// consumer can then miss the request while the sender misses the sleep.
/// This is what shows that the two models above can fail.
#[test]
#[should_panic(expected = "deadlock")]
fn without_the_fences_a_request_can_be_left_with_a_sleeping_consumer() {
    two_senders_and_a_consumer_that_sleeps(PARKED, false);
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
