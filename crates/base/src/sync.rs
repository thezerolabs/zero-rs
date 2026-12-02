//! The types the queues and the wait cell are built from: the atomics, the
//! cell that holds a slot or a waiter, the shared pointer to a queue, the
//! hint of a loop that waits for another thread, and a thread's handle and
//! its parking.
//!
//! In every build but one they are the standard library's. In this crate's
//! own tests built with `--cfg loom` they are loom's instead, so that the
//! models in `crate::model` run the code of the queues as it is, and not a
//! copy of it, under every order in which their threads can take their
//! steps.

#[cfg(not(all(test, loom)))]
mod types {
    pub(crate) use std::hint::spin_loop;
    pub(crate) use std::sync::Arc;
    pub(crate) use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    pub(crate) use std::thread::{Thread, current, park};

    /// The standard library's cell, reached the way loom's is: through a
    /// function that is given the pointer. That is all the difference there
    /// is, and it is gone once the calls are inlined.
    #[repr(transparent)]
    pub(crate) struct UnsafeCell<T>(std::cell::UnsafeCell<T>);

    impl<T> UnsafeCell<T> {
        pub(crate) fn new(value: T) -> UnsafeCell<T> {
            UnsafeCell(std::cell::UnsafeCell::new(value))
        }

        /// Calls `f` with a pointer to read the value through.
        #[inline(always)]
        pub(crate) fn with<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
            f(self.0.get())
        }

        /// Calls `f` with a pointer to write the value through.
        #[inline(always)]
        pub(crate) fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
            f(self.0.get())
        }
    }

    /// The value of an atomic that no other thread can reach any more.
    #[inline(always)]
    pub(crate) fn owned(atomic: &mut AtomicUsize) -> usize {
        *atomic.get_mut()
    }

    /// The value of a 64-bit atomic that no other thread can reach any more.
    #[inline(always)]
    pub(crate) fn owned_u64(atomic: &mut AtomicU64) -> u64 {
        *atomic.get_mut()
    }
}

#[cfg(all(test, loom))]
mod types {
    pub(crate) use loom::cell::UnsafeCell;
    pub(crate) use loom::hint::spin_loop;
    pub(crate) use loom::sync::Arc;
    pub(crate) use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    pub(crate) use loom::thread::{Thread, current, park};

    /// The value of an atomic that no other thread can reach any more.
    pub(crate) fn owned(atomic: &mut AtomicUsize) -> usize {
        atomic.with_mut(|value| *value)
    }

    /// The value of a 64-bit atomic that no other thread can reach any more.
    pub(crate) fn owned_u64(atomic: &mut AtomicU64) -> u64 {
        atomic.with_mut(|value| *value)
    }
}

pub(crate) use types::*;
