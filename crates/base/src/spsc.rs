//! A bounded queue with one producer and one consumer.
//!
//! Neither side ever waits: `push` hands the value back when the queue is
//! full and `pop` returns `None` when it is empty.

use std::mem::MaybeUninit;

use crate::pad::CachePadded;
use crate::sync::{Arc, AtomicUsize, Ordering, UnsafeCell, owned};

struct Ring<T> {
    slots: Box<[UnsafeCell<MaybeUninit<T>>]>,
    mask: usize,
    /// Next slot to read. Written only by the consumer.
    head: CachePadded<AtomicUsize>,
    /// Next slot to write. Written only by the producer.
    tail: CachePadded<AtomicUsize>,
}

// SAFETY: a slot is touched by the producer only between its own read of
// `head` and its store to `tail`, and by the consumer only after it has seen
// that store, so the two never touch one slot at the same time. Values move
// from one thread to the other, which is what `T: Send` allows.
unsafe impl<T: Send> Send for Ring<T> {}
// SAFETY: as above; the shared reference is only used through the two
// endpoints, each of which is owned by one thread.
unsafe impl<T: Send> Sync for Ring<T> {}

impl<T> Drop for Ring<T> {
    fn drop(&mut self) {
        let mut head = owned(&mut self.head);
        let tail = owned(&mut self.tail);
        while head != tail {
            // SAFETY: slots in `head..tail` hold values that were written and
            // never read, and `&mut self` means no endpoint is left.
            self.slots[head & self.mask].with_mut(|held| unsafe { (*held).assume_init_drop() });
            head = head.wrapping_add(1);
        }
    }
}

/// The sending end.
pub struct Producer<T> {
    ring: Arc<Ring<T>>,
    tail: usize,
    /// The consumer's position as last seen.
    head: usize,
}

/// The receiving end.
pub struct Consumer<T> {
    ring: Arc<Ring<T>>,
    head: usize,
    /// The producer's position as last seen.
    tail: usize,
}

/// Creates a queue that holds at least `capacity` values. The capacity is
/// rounded up to a power of two.
pub fn channel<T>(capacity: usize) -> (Producer<T>, Consumer<T>) {
    let cap = capacity.max(2).next_power_of_two();
    let slots = (0..cap)
        .map(|_| UnsafeCell::new(MaybeUninit::uninit()))
        .collect();
    let ring = Arc::new(Ring {
        slots,
        mask: cap - 1,
        head: CachePadded::new(AtomicUsize::new(0)),
        tail: CachePadded::new(AtomicUsize::new(0)),
    });
    (
        Producer {
            ring: ring.clone(),
            tail: 0,
            head: 0,
        },
        Consumer {
            ring,
            head: 0,
            tail: 0,
        },
    )
}

impl<T> Producer<T> {
    /// Adds a value, or hands it back if the queue is full.
    pub fn push(&mut self, value: T) -> Result<(), T> {
        let cap = self.ring.mask + 1;
        if self.tail.wrapping_sub(self.head) == cap {
            self.head = self.ring.head.load(Ordering::Acquire);
            if self.tail.wrapping_sub(self.head) == cap {
                return Err(value);
            }
        }
        // SAFETY: the slot at `tail` is free: the consumer has read
        // everything before `head`, and `tail - head < cap`.
        self.ring.slots[self.tail & self.ring.mask].with_mut(|free| unsafe {
            (*free).write(value);
        });
        self.tail = self.tail.wrapping_add(1);
        self.ring.tail.store(self.tail, Ordering::Release);
        Ok(())
    }

    /// How many values the queue can hold.
    pub fn capacity(&self) -> usize {
        self.ring.mask + 1
    }

    /// How many values are waiting, as far as this end can tell.
    pub fn len(&self) -> usize {
        self.tail
            .wrapping_sub(self.ring.head.load(Ordering::Acquire))
    }

    /// Whether nothing is waiting, as far as this end can tell.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the consumer is gone.
    pub fn is_closed(&self) -> bool {
        Arc::strong_count(&self.ring) == 1
    }
}

impl<T> Consumer<T> {
    /// Takes the oldest value, if there is one.
    pub fn pop(&mut self) -> Option<T> {
        if self.head == self.tail {
            self.tail = self.ring.tail.load(Ordering::Acquire);
            if self.head == self.tail {
                return None;
            }
        }
        // SAFETY: the slot at `head` was written before the producer stored a
        // `tail` beyond it, and it has not been read yet.
        let value = self.ring.slots[self.head & self.ring.mask]
            .with(|held| unsafe { (*held).assume_init_read() });
        self.head = self.head.wrapping_add(1);
        self.ring.head.store(self.head, Ordering::Release);
        Some(value)
    }

    /// Whether nothing is waiting right now.
    pub fn is_empty(&self) -> bool {
        self.head == self.ring.tail.load(Ordering::Acquire)
    }

    /// Whether the producer is gone. Values it sent may still be waiting.
    pub fn is_closed(&self) -> bool {
        Arc::strong_count(&self.ring) == 1
    }
}

// These run on threads of the operating system, where a queue built for a
// model cannot be used. The models are in `crate::model`.
#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn fills_and_drains_in_order() {
        let (mut tx, mut rx) = channel::<u32>(4);
        assert_eq!(tx.capacity(), 4);
        for i in 0..4 {
            tx.push(i).unwrap();
        }
        assert_eq!(tx.push(9), Err(9));
        assert_eq!(rx.pop(), Some(0));
        tx.push(4).unwrap();
        for i in 1..5 {
            assert_eq!(rx.pop(), Some(i));
        }
        assert_eq!(rx.pop(), None);
        assert!(rx.is_empty());
    }

    #[test]
    fn drops_what_was_never_read() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct D;
        impl Drop for D {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::SeqCst);
            }
        }
        let (mut tx, mut rx) = channel::<D>(8);
        for _ in 0..5 {
            assert!(tx.push(D).is_ok());
        }
        drop(rx.pop());
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
        drop(tx);
        assert!(rx.is_closed());
        drop(rx);
        assert_eq!(DROPS.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn carries_every_value_across_threads() {
        const N: u64 = 200_000;
        let (mut tx, mut rx) = channel::<u64>(64);
        let producer = std::thread::spawn(move || {
            for i in 0..N {
                let mut v = i;
                loop {
                    match tx.push(v) {
                        Ok(()) => break,
                        Err(back) => {
                            v = back;
                            std::hint::spin_loop();
                        }
                    }
                }
            }
        });
        let mut expect = 0;
        while expect < N {
            match rx.pop() {
                Some(v) => {
                    assert_eq!(v, expect);
                    expect += 1;
                }
                None => std::hint::spin_loop(),
            }
        }
        producer.join().unwrap();
        assert_eq!(rx.pop(), None);
    }
}
