//! A bounded queue with many producers and one consumer.
//!
//! Neither side ever waits: `push` hands the value back when the queue is
//! full and `pop` returns `None` when it is empty. Each slot carries a
//! sequence number that says whose turn it is, so producers only contend on
//! one counter.

use std::mem::MaybeUninit;

pub use crate::drr::{NamespaceTagged, TaggedCommand, tagged_channel};
use crate::pad::CachePadded;
use crate::sync::{Arc, AtomicU64, Ordering, UnsafeCell, owned_u64, spin_loop};

// Said here, where the reason is, rather than left to an unresolved import of
// `AtomicU64` that gives none.
#[cfg(not(target_has_atomic = "64"))]
compile_error!(
    "zero-rs-base needs atomics of 64 bits: the positions of its queue of many producers are 64 bits wide on every target, so that no position ever reaches the bit that marks the queue closed"
);

/// Set in `tail` once the receiver has closed the queue.
///
/// Positions are 64 bits wide on every target, whatever the width of a
/// pointer, so that no position reaches this bit: that takes 2^63 pushes,
/// about 89,000 years at 3,274,480 a second (the fastest rate of a whole
/// server that `docs/BENCHMARKS.md` reports) and about 292 years at a
/// billion a second. Positions as wide as a `usize` reached it after 2^31
/// pushes on a 32-bit target, about 11 minutes at that rate; the queue then
/// refused every push as if it were closed, and [`Receiver::close`] never
/// ended.
const CLOSED: u64 = 1 << 63;

/// The slot of position `pos`. The mask is below the number of slots, so
/// only the low bits of a position count, and the cast to a `usize` keeps
/// them on every target.
#[inline(always)]
fn index(pos: u64, mask: usize) -> usize {
    pos as usize & mask
}

struct Slot<T> {
    /// `pos` when the slot is free for the producer at `pos`; `pos + 1` when
    /// it holds the value written at `pos`.
    seq: AtomicU64,
    value: UnsafeCell<MaybeUninit<T>>,
}

struct Queue<T> {
    slots: Box<[Slot<T>]>,
    mask: usize,
    /// Next position to write. Advanced by producers with compare-and-swap.
    tail: CachePadded<AtomicU64>,
    /// Next position to read. Written only by the consumer.
    head: CachePadded<AtomicU64>,
}

// SAFETY: a producer writes a slot only after winning the compare-and-swap
// for its position, and the consumer reads it only after the producer has
// published the slot's sequence number, so no slot is accessed from two
// threads at once. Values move between threads, which `T: Send` allows.
unsafe impl<T: Send> Send for Queue<T> {}
// SAFETY: as above.
unsafe impl<T: Send> Sync for Queue<T> {}

impl<T> Drop for Queue<T> {
    fn drop(&mut self) {
        let mut head = owned_u64(&mut self.head);
        loop {
            let slot = &mut self.slots[index(head, self.mask)];
            if owned_u64(&mut slot.seq) != head.wrapping_add(1) {
                break;
            }
            // SAFETY: the sequence number says the slot holds a value that
            // was never read, and `&mut self` means no endpoint is left.
            slot.value
                .with_mut(|held| unsafe { (*held).assume_init_drop() });
            head = head.wrapping_add(1);
        }
    }
}

/// A sending end. Clone it for each producer.
pub struct Sender<T> {
    queue: Arc<Queue<T>>,
}

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Sender<T> {
        Sender {
            queue: self.queue.clone(),
        }
    }
}

/// The receiving end.
pub struct Receiver<T> {
    queue: Arc<Queue<T>>,
    head: u64,
}

/// Creates a queue that holds at least `capacity` values. The capacity is
/// rounded up to a power of two.
pub fn channel<T>(capacity: usize) -> (Sender<T>, Receiver<T>) {
    starting_at(capacity, 0)
}

/// A queue whose positions start at `start`, as if `start` values had
/// already passed through it.
fn starting_at<T>(capacity: usize, start: u64) -> (Sender<T>, Receiver<T>) {
    let cap = capacity.max(2).next_power_of_two();
    let mask = cap - 1;
    let slots = (0..cap)
        .map(|i| Slot {
            // The position of `start..start + cap` whose slot this is.
            seq: AtomicU64::new(start + ((i as u64).wrapping_sub(start) & mask as u64)),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        })
        .collect();
    let queue = Arc::new(Queue {
        slots,
        mask,
        tail: CachePadded::new(AtomicU64::new(start)),
        head: CachePadded::new(AtomicU64::new(start)),
    });
    (
        Sender {
            queue: queue.clone(),
        },
        Receiver { queue, head: start },
    )
}

/// A queue whose positions start at `start`, so that a test or a model can
/// take them across a count a few values away instead of billions.
#[cfg(test)]
pub(crate) fn channel_starting_at<T>(capacity: usize, start: u64) -> (Sender<T>, Receiver<T>) {
    assert_eq!(start & CLOSED, 0, "a position starts below the closed flag");
    starting_at(capacity, start)
}

impl<T> Sender<T> {
    /// Adds a value, or hands it back if the queue is full or closed.
    pub fn push(&self, value: T) -> Result<(), T> {
        let q = &*self.queue;
        let mut pos = q.tail.load(Ordering::Relaxed);
        loop {
            if pos & CLOSED != 0 {
                return Err(value);
            }
            let slot = &q.slots[index(pos, q.mask)];
            let seq = slot.seq.load(Ordering::Acquire);
            // Signed at the width of the positions, not of a pointer.
            let diff = seq.wrapping_sub(pos) as i64;
            if diff == 0 {
                match q.tail.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // SAFETY: winning the exchange makes this thread the
                        // only writer of the slot until `seq` is published.
                        slot.value.with_mut(|free| unsafe {
                            (*free).write(value);
                        });
                        slot.seq.store(pos.wrapping_add(1), Ordering::Release);
                        return Ok(());
                    }
                    Err(now) => pos = now,
                }
            } else if diff < 0 {
                return Err(value);
            } else {
                pos = q.tail.load(Ordering::Relaxed);
            }
        }
    }

    /// How many values the queue can hold.
    pub fn capacity(&self) -> usize {
        self.queue.mask + 1
    }

    /// An approximate count of values waiting, suitable for statistics and
    /// conservative upper-bound thresholds.
    ///
    /// It is exact when the calling thread has seen every push and pop made
    /// so far: it made them, or it joined the threads that did. Otherwise it
    /// reads the receiver's position first (`Acquire`) and then the producers'
    /// (`Relaxed`), which is never below the first, and counts the positions
    /// between them. Because the receiver's position can advance between the
    /// two loads, the result is never below what waited for the producers'
    /// position it read (a concurrent producer's push need not be visible
    /// yet), and may exceed what waited at any single instant by the number of
    /// pops completed between those two loads, clamped to the capacity. Do not
    /// use it to decide whether a push will succeed or a pop will find a
    /// value: `push` and `pop` say that themselves.
    pub fn len(&self) -> usize {
        let (head, tail) = self.positions();
        // `head <= tail` (see `positions`), so the difference does not wrap;
        // it is never above the capacity, which is a `usize`.
        tail.wrapping_sub(head).min(self.queue.mask as u64 + 1) as usize
    }

    /// The receiver's position and the producers', `(head, tail)`, read as
    /// [`Sender::len`] reads them; a model reads them through this too.
    ///
    /// The receiver's position is read first, with `Acquire`, against the
    /// `Release` store of it in `Receiver::pop`. Every push of a position
    /// below it then happened before the producers' position is read, so
    /// that read is never below it.
    #[inline(always)]
    pub(crate) fn positions(&self) -> (u64, u64) {
        let head = self.queue.head.load(Ordering::Acquire);
        let tail = self.queue.tail.load(Ordering::Relaxed) & !CLOSED;
        (head, tail)
    }

    /// The two positions as `len` read them before it read the receiver's
    /// first: the producers' and then the receiver's, neither ordered
    /// against the other. Kept for a model that shows a pop between the two
    /// reads putting the receiver's position past the producers'.
    #[cfg(all(test, loom))]
    pub(crate) fn positions_read_producers_first(&self) -> (u64, u64) {
        let tail = self.queue.tail.load(Ordering::Relaxed) & !CLOSED;
        let head = self.queue.head.load(Ordering::Relaxed);
        (head, tail)
    }

    /// Whether the receiver has closed the queue. A closed queue takes no
    /// more values until [`Receiver::reopen`] opens it again.
    pub fn is_closed(&self) -> bool {
        self.queue.tail.load(Ordering::Acquire) & CLOSED != 0
    }

    /// Whether nothing is waiting, by the count of [`Sender::len`], and as
    /// exact as that is.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many values have been pushed since the queue was made, as a
    /// `u64` whatever the width of a `usize`, so that a caller keeps its
    /// counts the same on every target. Read by a sender just after its own
    /// push, it is past the
    /// position that push wrote: the value is out of the queue once
    /// [`Sender::taken`] has reached it.
    pub fn pushed(&self) -> u64 {
        self.queue.tail.load(Ordering::Relaxed) & !CLOSED
    }

    /// How many values the receiver has taken since the queue was made,
    /// counted as [`Sender::pushed`] is. It may lag behind the receiver,
    /// and never runs ahead of it.
    pub fn taken(&self) -> u64 {
        self.queue.head.load(Ordering::Relaxed)
    }
}

impl<T> Receiver<T> {
    /// Takes the oldest value, if there is one.
    ///
    /// Returns `None` while a producer is in the middle of writing the oldest
    /// slot, even if later slots are complete.
    pub fn pop(&mut self) -> Option<T> {
        let q = &*self.queue;
        let slot = &q.slots[index(self.head, q.mask)];
        if slot.seq.load(Ordering::Acquire) != self.head.wrapping_add(1) {
            return None;
        }
        // SAFETY: the sequence number says the producer finished writing the
        // slot, and only this consumer reads it.
        let value = slot
            .value
            .with(|held| unsafe { (*held).assume_init_read() });
        slot.seq
            .store(self.head.wrapping_add(q.mask as u64 + 1), Ordering::Release);
        self.head = self.head.wrapping_add(1);
        // `Release`, so that a sender that reads this position with
        // `Acquire` reads a producers' position no older than it (see
        // `Sender::positions`).
        q.head.store(self.head, Ordering::Release);
        Some(value)
    }

    /// Whether nothing is ready to read right now.
    pub fn is_empty(&self) -> bool {
        let q = &*self.queue;
        q.slots[index(self.head, q.mask)]
            .seq
            .load(Ordering::Acquire)
            != self.head.wrapping_add(1)
    }

    /// Closes the queue and hands every value still in it to `each`.
    ///
    /// From the moment `CLOSED` is set no `push` can win a slot until
    /// [`Receiver::reopen`] opens the queue again, and when `close` returns
    /// the queue is empty. Every `push` that succeeded before `close` returned
    /// is either popped before or handed to `each` here, never seen after a
    /// later reopen. A concurrent `push` started before `close` that has not
    /// yet won the compare-and-swap on `tail` either observes `CLOSED` and is
    /// handed back to its sender, or—if stalled across both `close` and
    /// `reopen`—may linearize after `reopen`.
    pub fn close(&mut self, mut each: impl FnMut(T)) {
        let q = &*self.queue;
        // After this no producer can win the exchange on `tail`: one that
        // read the old value fails and then sees the bit.
        let end = q.tail.fetch_or(CLOSED, Ordering::SeqCst) & !CLOSED;
        while self.head != end {
            match self.pop() {
                Some(value) => each(value),
                // A producer that won its slot before the close is still
                // writing it.
                None => spin_loop(),
            }
        }
    }

    /// Opens a closed queue again so producers may push values once more.
    ///
    /// Does nothing if the queue is already open. If an earlier
    /// [`Receiver::close`] stopped mid-drain (for example because its
    /// callback panicked), any values still left from before the close are
    /// drained and dropped before the closed flag is cleared, so nothing
    /// pushed before a close is ever popped after `reopen`.
    ///
    /// Positions continue from where the queue stopped instead of resetting
    /// to zero, so [`Sender::pushed`], [`Sender::taken`] and [`Sender::len`]
    /// stay monotonic across closes and reopens.
    pub fn reopen(&mut self) {
        let tail = self.queue.tail.load(Ordering::Relaxed);
        if tail & CLOSED == 0 {
            return;
        }
        let end = tail & !CLOSED;
        while self.head != end {
            match self.pop() {
                Some(value) => drop(value),
                // A producer that won its slot before the close is still
                // writing it.
                None => spin_loop(),
            }
        }
        // Only the receiver sets or clears `CLOSED`, and no producer can win
        // the exchange on `tail` while `CLOSED` is set, so `tail` is still
        // `end | CLOSED`. `SeqCst` orders clearing the flag with `close`.
        self.queue.tail.store(end, Ordering::SeqCst);
    }

    /// Whether every sender is gone. Values they sent may still be waiting.
    pub fn is_closed(&self) -> bool {
        Arc::strong_count(&self.queue) == 1
    }

    /// How many values the queue can hold.
    pub fn capacity(&self) -> usize {
        self.queue.mask + 1
    }
}

// These run on threads of the operating system, where a queue built for a
// model cannot be used. The models are in `crate::model`.
#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    // `len` is exact when the calling thread has seen every push and pop, as
    // here, where it made them all. What it reads while other threads push
    // and pop no test on one thread can show; a model in `crate::model` does.
    #[test]
    fn len_is_exact_when_no_other_thread_is_at_work() {
        let (tx, mut rx) = channel::<u32>(4);
        assert_eq!(tx.len(), 0);
        for i in 0..4 {
            tx.push(i).unwrap();
            assert_eq!(tx.len(), i as usize + 1);
        }
        assert_eq!(tx.push(9), Err(9));
        assert_eq!(tx.len(), 4, "a refused push adds nothing");
        for i in 0..4 {
            assert_eq!(rx.pop(), Some(i));
            assert_eq!(tx.len(), 3 - i as usize);
        }
        for i in 0..10 {
            tx.push(i).unwrap();
            assert_eq!(tx.len(), 1);
            assert_eq!(rx.pop(), Some(i));
            assert_eq!(tx.len(), 0);
        }
    }

    #[test]
    fn fills_and_drains_in_order() {
        let (tx, mut rx) = channel::<u32>(4);
        for i in 0..4 {
            tx.push(i).unwrap();
        }
        assert_eq!(tx.push(9), Err(9));
        assert_eq!(tx.len(), 4);
        assert_eq!(rx.pop(), Some(0));
        tx.push(4).unwrap();
        for i in 1..5 {
            assert_eq!(rx.pop(), Some(i));
        }
        assert_eq!(rx.pop(), None);
        assert!(rx.is_empty());
        // Many laps around the ring.
        for i in 0..1000 {
            tx.push(i).unwrap();
            assert_eq!(rx.pop(), Some(i));
        }
    }

    #[test]
    fn a_sender_tells_how_many_were_pushed_and_how_many_taken() {
        let (tx, mut rx) = channel::<u32>(4);
        let other = tx.clone();
        assert_eq!((tx.pushed(), tx.taken()), (0, 0));
        tx.push(1).unwrap();
        let mine = tx.pushed();
        other.push(2).unwrap();
        assert_eq!((mine, tx.pushed(), other.pushed()), (1, 2, 2));
        assert_eq!(rx.pop(), Some(1));
        assert_eq!(tx.taken(), 1);
        assert!(tx.taken() >= mine, "the first push is out of the queue");
        assert_eq!(rx.pop(), Some(2));
        assert_eq!(other.taken(), 2);
        // A full queue counts nothing it did not take, and a closed one
        // keeps its count.
        for i in 0..4 {
            tx.push(i).unwrap();
        }
        assert_eq!(tx.push(9), Err(9));
        assert_eq!(tx.pushed(), 6);
        rx.close(|_| {});
        assert_eq!((tx.pushed(), tx.taken()), (6, 6));
    }

    #[test]
    fn a_closed_queue_takes_nothing_more_and_loses_nothing() {
        let (tx, mut rx) = channel::<u32>(8);
        for i in 0..5 {
            tx.push(i).unwrap();
        }
        assert_eq!(rx.pop(), Some(0));
        assert!(!tx.is_closed());
        let mut rest = Vec::new();
        rx.close(|v| rest.push(v));
        assert_eq!(rest, vec![1, 2, 3, 4]);
        assert!(tx.is_closed());
        assert_eq!(tx.push(9), Err(9));
        assert_eq!(tx.len(), 0);
        assert_eq!(rx.pop(), None);
    }

    #[test]
    fn closing_under_fire_accounts_for_every_value() {
        // Producers push as fast as they can while the consumer closes. Each
        // value was either popped, handed over by `close`, or given back.
        use std::sync::atomic::AtomicU64;
        for round in 0..20 {
            let (tx, mut rx) = channel::<u64>(64);
            let given_back = Arc::new(AtomicU64::new(0));
            let accepted = Arc::new(AtomicU64::new(0));
            let producers: Vec<_> = (0..4)
                .map(|_| {
                    let tx = tx.clone();
                    let given_back = given_back.clone();
                    let accepted = accepted.clone();
                    std::thread::spawn(move || {
                        loop {
                            match tx.push(1) {
                                Ok(()) => {
                                    accepted.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(_) if tx.is_closed() => {
                                    given_back.fetch_add(1, Ordering::Relaxed);
                                    return;
                                }
                                Err(_) => std::hint::spin_loop(),
                            }
                        }
                    })
                })
                .collect();
            let mut seen = 0u64;
            for _ in 0..(round * 500) {
                if rx.pop().is_some() {
                    seen += 1;
                }
            }
            rx.close(|_| seen += 1);
            for p in producers {
                p.join().unwrap();
            }
            assert_eq!(rx.pop(), None);
            assert_eq!(seen, accepted.load(Ordering::Relaxed), "round {round}");
            assert_eq!(given_back.load(Ordering::Relaxed), 4);
        }
    }

    #[test]
    fn drops_what_was_never_read() {
        let marker = Arc::new(());
        let (tx, mut rx) = channel::<Arc<()>>(8);
        for _ in 0..6 {
            tx.push(marker.clone()).unwrap();
        }
        drop(rx.pop());
        assert_eq!(Arc::strong_count(&marker), 6);
        drop(tx);
        assert!(rx.is_closed());
        drop(rx);
        assert_eq!(Arc::strong_count(&marker), 1);
    }

    #[test]
    fn many_producers_lose_nothing_and_keep_their_own_order() {
        const PRODUCERS: u64 = 4;
        const EACH: u64 = 50_000;
        let (tx, mut rx) = channel::<u64>(128);
        let threads: Vec<_> = (0..PRODUCERS)
            .map(|p| {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    for i in 0..EACH {
                        let mut v = (p << 32) | i;
                        loop {
                            match tx.push(v) {
                                Ok(()) => break,
                                Err(back) => {
                                    v = back;
                                    std::thread::yield_now();
                                }
                            }
                        }
                    }
                })
            })
            .collect();
        let mut next = [0u64; PRODUCERS as usize];
        let mut seen = 0;
        while seen < PRODUCERS * EACH {
            match rx.pop() {
                Some(v) => {
                    let p = (v >> 32) as usize;
                    assert_eq!(v & 0xffff_ffff, next[p], "producer {p} out of order");
                    next[p] += 1;
                    seen += 1;
                }
                None => std::thread::yield_now(),
            }
        }
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(rx.pop(), None);
    }

    /// Positions a few values below each count at which a position of 32
    /// bits would wrap or reach a flag in its top bit, and below the count a
    /// lap of the ring after that: a queue started there crosses them all.
    fn starts_below_the_counts_of_32_bits(capacity: u64) -> [u64; 3] {
        [(1 << 31) - 3, (1 << 32) - 3, (1 << 32) + capacity - 3]
    }

    #[test]
    fn a_queue_fills_drains_and_keeps_its_order_across_2_to_the_31_and_2_to_the_32() {
        for start in starts_below_the_counts_of_32_bits(4) {
            let (tx, mut rx) = channel_starting_at::<u64>(4, start);
            assert_eq!((tx.pushed(), tx.taken()), (start, start));
            let mut next = 0;
            // Full, refused and drained, four laps around the ring.
            for _ in 0..4 {
                for i in 0..4 {
                    tx.push(next + i).unwrap();
                }
                assert_eq!(tx.push(99), Err(99), "start {start:#x}");
                assert!(!tx.is_closed(), "start {start:#x}");
                assert_eq!(tx.len(), 4, "start {start:#x}");
                for i in 0..4 {
                    assert_eq!(rx.pop(), Some(next + i), "start {start:#x}");
                }
                assert_eq!(rx.pop(), None);
                assert!(rx.is_empty() && tx.is_empty(), "start {start:#x}");
                next += 4;
            }
            // Then one at a time.
            for i in 0..8 {
                tx.push(next + i).unwrap();
                assert_eq!(tx.len(), 1, "start {start:#x}");
                assert_eq!(rx.pop(), Some(next + i), "start {start:#x}");
            }
            let at = start + next + 8;
            assert_eq!((tx.pushed(), tx.taken()), (at, at), "start {start:#x}");
        }
    }

    #[test]
    fn a_queue_closed_across_2_to_the_31_and_2_to_the_32_hands_over_what_it_holds_and_ends() {
        for start in starts_below_the_counts_of_32_bits(8) {
            let (tx, mut rx) = channel_starting_at::<u64>(8, start);
            for i in 0..6 {
                tx.push(i).unwrap();
            }
            assert_eq!(rx.pop(), Some(0));
            assert!(!tx.is_closed(), "start {start:#x}");
            let mut rest = Vec::new();
            rx.close(|v| rest.push(v));
            assert_eq!(rest, [1, 2, 3, 4, 5], "start {start:#x}");
            assert!(tx.is_closed(), "start {start:#x}");
            assert_eq!(tx.push(9), Err(9));
            assert_eq!(tx.len(), 0, "start {start:#x}");
            assert_eq!(rx.pop(), None);
            let at = start + 6;
            assert_eq!((tx.pushed(), tx.taken()), (at, at), "start {start:#x}");
        }
        // Closed empty with its positions at the count itself: where a close
        // of positions of 32 bits waited for good.
        for start in [1 << 31, 1 << 32] {
            let (tx, mut rx) = channel_starting_at::<u64>(2, start);
            assert!(!tx.is_closed(), "start {start:#x}");
            tx.push(7).unwrap();
            assert_eq!(rx.pop(), Some(7));
            rx.close(|v| panic!("{v} was taken already"));
            assert!(tx.is_closed(), "start {start:#x}");
            assert_eq!(tx.push(8), Err(8));
        }
    }

    #[test]
    fn a_queue_dropped_across_2_to_the_32_drops_what_was_never_read() {
        for start in starts_below_the_counts_of_32_bits(8) {
            let marker = Arc::new(());
            let (tx, mut rx) = channel_starting_at::<Arc<()>>(8, start);
            for _ in 0..6 {
                tx.push(marker.clone()).unwrap();
            }
            drop(rx.pop());
            assert_eq!(Arc::strong_count(&marker), 6, "start {start:#x}");
            drop(tx);
            drop(rx);
            assert_eq!(Arc::strong_count(&marker), 1, "start {start:#x}");
        }
    }

    // No target whose `usize` is 32 bits wide is installed here, so this
    // does on the host the arithmetic such a target did when the positions
    // were a `usize` and the closed flag was its top bit.
    #[test]
    fn positions_of_32_bits_looked_closed_after_2_to_the_31_pushes_and_their_close_never_ended() {
        let closed = 1u32 << 31;
        // Both positions after 2^31 values were pushed and popped.
        let (tail, head) = (1u32 << 31, 1u32 << 31);
        assert_ne!(tail & closed, 0, "every push was refused as if closed");
        let end = (tail | closed) & !closed;
        assert_eq!(end, 0);
        assert_ne!(head, end, "the close waited for a position never reached");
        // Positions of 64 bits keep the same counts clear of the flag.
        assert_eq!(CLOSED, 1 << 63);
        for pos in [1u64 << 31, 1 << 32, (1 << 32) + 8, u64::from(u32::MAX)] {
            assert_eq!(pos & CLOSED, 0);
            assert_eq!((pos | CLOSED) & !CLOSED, pos);
        }
    }

    #[test]
    fn sender_refused_while_closed_is_accepted_after_reopen_and_pre_close_values_stay_drained() {
        let (tx, mut rx) = channel::<u32>(4);
        tx.push(1).unwrap();
        tx.push(2).unwrap();

        let mut drained = Vec::new();
        rx.close(|v| drained.push(v));
        assert_eq!(drained, [1, 2]);
        assert!(tx.is_closed());
        assert_eq!(tx.len(), 0);
        assert_eq!(tx.push(3), Err(3));
        assert_eq!(rx.pop(), None);

        rx.reopen();
        assert!(!tx.is_closed());
        assert_eq!(
            rx.pop(),
            None,
            "nothing pushed before close is seen after reopen"
        );
        assert_eq!(tx.pushed(), 2);
        assert_eq!(tx.taken(), 2);

        tx.push(4).unwrap();
        tx.push(5).unwrap();
        assert_eq!(tx.len(), 2);
        assert_eq!(rx.pop(), Some(4));
        assert_eq!(rx.pop(), Some(5));
        assert_eq!(rx.pop(), None);
        assert_eq!(tx.pushed(), 4);
        assert_eq!(tx.taken(), 4);
    }

    #[test]
    fn reopen_on_open_queue_is_a_noop_and_keeps_queued_values() {
        let (tx, mut rx) = channel::<u32>(4);
        tx.push(10).unwrap();
        tx.push(20).unwrap();
        rx.reopen();
        assert!(!tx.is_closed());
        assert_eq!(tx.len(), 2);
        assert_eq!(rx.pop(), Some(10));
        assert_eq!(rx.pop(), Some(20));
        assert_eq!(rx.pop(), None);
    }

    #[test]
    fn reopen_drains_and_drops_values_left_after_a_panicking_close() {
        let marker = Arc::new(());
        let (tx, mut rx) = channel::<(u32, Arc<()>)>(4);
        for i in 0..3 {
            tx.push((i, marker.clone())).unwrap();
        }
        assert_eq!(Arc::strong_count(&marker), 4);

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rx.close(|(i, _)| {
                if i == 1 {
                    panic!("stop mid-drain");
                }
            });
        }));
        assert!(panicked.is_err());
        assert!(tx.is_closed());
        // Item 2 remained queued when `close` unwound.
        assert_eq!(Arc::strong_count(&marker), 2);

        rx.reopen();
        assert!(!tx.is_closed());
        assert_eq!(Arc::strong_count(&marker), 1);
        assert_eq!(rx.pop(), None);

        tx.push((99, marker.clone())).unwrap();
        let (got, held) = rx.pop().unwrap();
        assert_eq!(got, 99);
        drop(held);
        assert_eq!(Arc::strong_count(&marker), 1);
    }

    #[test]
    fn repeated_close_and_reopen_cycles_keep_positions_monotonic_and_cross_2_to_the_32() {
        for start in [0, (1u64 << 31) - 2, (1u64 << 32) - 2] {
            let (tx, mut rx) = channel_starting_at::<u64>(4, start);
            let mut expected_total = start;
            for round in 0..16u64 {
                let count = (round % 4) + 1;
                for i in 0..count {
                    tx.push(round * 10 + i).unwrap();
                }
                expected_total += count;
                // Pop the first value before closing on alternating rounds.
                let mut seen = Vec::new();
                if round.is_multiple_of(2)
                    && let Some(v) = rx.pop()
                {
                    seen.push(v);
                }
                rx.close(|v| seen.push(v));
                let want: Vec<u64> = (0..count).map(|i| round * 10 + i).collect();
                assert_eq!(seen, want, "start {start:#x} round {round}");
                assert!(tx.is_closed());
                assert_eq!(tx.push(u64::MAX), Err(u64::MAX));
                assert_eq!(tx.pushed(), expected_total);
                assert_eq!(tx.taken(), expected_total);

                // Calling `close` a second time before `reopen` is harmless.
                rx.close(|v| panic!("unexpected value {v} on second close"));
                rx.reopen();
                assert!(!tx.is_closed());
                assert_eq!(rx.pop(), None);
            }
        }
    }

    #[test]
    fn concurrent_producers_across_close_drain_and_reopen_lose_and_duplicate_nothing() {
        use std::sync::atomic::AtomicBool;

        let rounds: usize = if cfg!(miri) { 6 } else { 40 };
        let producer_count: usize = if cfg!(miri) { 2 } else { 3 };
        let marker = Arc::new(());
        let (tx, mut rx) = channel::<(usize, usize, Arc<()>)>(8);

        for round in 0..rounds {
            // Accepted strictly before close: must be seen in `drained`, never after reopen.
            let pre_tag = usize::MAX - round;
            tx.push((producer_count, pre_tag, marker.clone())).unwrap();

            let stop = Arc::new(AtomicBool::new(false));
            let handles: Vec<_> = (0..producer_count)
                .map(|id| {
                    let tx = tx.clone();
                    let stop = stop.clone();
                    let marker = marker.clone();
                    std::thread::spawn(move || {
                        let mut accepted = Vec::new();
                        let mut seq = 0usize;
                        let limit = if cfg!(miri) { 4 } else { 32 };
                        while seq < limit && !stop.load(Ordering::Relaxed) {
                            if tx.push((id, seq, marker.clone())).is_ok() {
                                accepted.push(seq);
                            }
                            seq += 1;
                        }
                        accepted
                    })
                })
                .collect();

            let mut drained = Vec::new();
            while let Some((id, seq, _)) = rx.pop() {
                drained.push((id, seq));
            }
            rx.close(|(id, seq, _)| drained.push((id, seq)));
            assert!(tx.is_closed());
            assert!(tx.push((producer_count, 0, marker.clone())).is_err());
            stop.store(true, Ordering::Relaxed);

            let mut expected: Vec<Vec<usize>> = Vec::with_capacity(producer_count);
            for h in handles {
                expected.push(h.join().unwrap());
            }

            assert!(
                drained.contains(&(producer_count, pre_tag)),
                "round {round}: pre-close value was not drained"
            );

            rx.reopen();
            assert!(
                rx.pop().is_none(),
                "round {round}: pre-close value remained visible after reopen"
            );

            // After reopen a sender that previously saw closed succeeds.
            tx.push((producer_count, round, marker.clone())).unwrap();
            let (id, seq, _) = rx.pop().unwrap();
            assert_eq!((id, seq), (producer_count, round));

            let mut got: Vec<Vec<usize>> = vec![Vec::new(); producer_count];
            for (id, seq) in drained {
                if id < producer_count {
                    got[id].push(seq);
                }
            }
            assert_eq!(got, expected, "round {round}");
            assert_eq!(Arc::strong_count(&marker), 1, "round {round}: leaked value");
        }
    }

    #[test]
    fn live_producers_across_close_and_reopen_lose_and_duplicate_nothing() {
        use std::sync::atomic::AtomicBool;

        let producer_count: usize = if cfg!(miri) { 2 } else { 3 };
        let cycles: usize = if cfg!(miri) { 4 } else { 24 };
        let marker = Arc::new(());
        let (tx, mut rx) = channel::<(usize, usize, Arc<()>)>(8);
        let stop = Arc::new(AtomicBool::new(false));

        let handles: Vec<_> = (0..producer_count)
            .map(|id| {
                let tx = tx.clone();
                let stop = stop.clone();
                let marker = marker.clone();
                std::thread::spawn(move || {
                    let mut accepted = Vec::new();
                    let mut seq = 0usize;
                    while !stop.load(Ordering::Relaxed) {
                        if tx.push((id, seq, marker.clone())).is_ok() {
                            accepted.push(seq);
                            seq += 1;
                        } else {
                            std::thread::yield_now();
                        }
                    }
                    accepted
                })
            })
            .collect();

        let mut got: Vec<Vec<usize>> = vec![Vec::new(); producer_count];
        for _ in 0..cycles {
            while let Some((id, seq, _)) = rx.pop() {
                got[id].push(seq);
            }
            rx.close(|(id, seq, _)| got[id].push(seq));
            assert!(rx.pop().is_none());
            // Reopen while producers are still alive and pushing concurrently.
            rx.reopen();
            std::thread::yield_now();
        }
        stop.store(true, Ordering::Relaxed);
        let expected: Vec<Vec<usize>> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        while let Some((id, seq, _)) = rx.pop() {
            got[id].push(seq);
        }
        assert_eq!(got, expected);
        assert_eq!(
            Arc::strong_count(&marker),
            1,
            "leaked value across live reopen"
        );
    }
}
