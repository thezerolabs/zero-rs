//! The system allocator with counters, for tests and benchmarks.
//!
//! A test or a benchmark binary installs [`Counting`] with
//! `#[global_allocator]` to count allocations or to see how many bytes are in
//! use. No library installs it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// The system allocator, counting the allocations made while counting is on
/// and, when made with [`Counting::keeping_bytes`], the bytes in use.
///
/// Counting allocations costs one load of a word that stays off until
/// [`Counting::start`] or [`Counting::start_here`]. Keeping the bytes in use
/// costs an atomic addition on every allocation and every release, so
/// [`Counting::new`] does not keep them.
#[derive(Debug)]
pub struct Counting {
    /// Whose allocations are counted: [`OFF`], [`EVERY`] thread's, or the
    /// thread with that [`this_thread`].
    counted: AtomicUsize,
    allocations: AtomicU64,
    keep_bytes: bool,
    bytes: AtomicUsize,
}

impl Counting {
    /// An allocator that counts allocations while counting is on.
    pub const fn new() -> Counting {
        Counting {
            counted: AtomicUsize::new(OFF),
            allocations: AtomicU64::new(0),
            keep_bytes: false,
            bytes: AtomicUsize::new(0),
        }
    }

    /// An allocator that also keeps the number of bytes in use, from the
    /// first allocation on.
    pub const fn keeping_bytes() -> Counting {
        Counting {
            keep_bytes: true,
            ..Counting::new()
        }
    }

    /// Starts counting allocations, from zero, made by any thread.
    pub fn start(&self) {
        self.allocations.store(0, Ordering::Relaxed);
        self.counted.store(EVERY, Ordering::Relaxed);
    }

    /// Starts counting allocations, from zero, made by the calling thread
    /// only. Another thread's are not counted: the test harness's own thread,
    /// for one, allocates as it starts a test, and a loaded machine can run
    /// that late, while the test counts.
    pub fn start_here(&self) {
        self.allocations.store(0, Ordering::Relaxed);
        self.counted.store(this_thread(), Ordering::Relaxed);
    }

    /// Stops counting allocations. Returns how many were made since
    /// [`Counting::start`] or [`Counting::start_here`], by the threads it
    /// counts; a reallocation counts as one.
    pub fn stop(&self) -> u64 {
        self.counted.store(OFF, Ordering::Relaxed);
        self.allocations.load(Ordering::Relaxed)
    }

    /// The bytes allocated and not yet released, by every thread. Always zero
    /// for an allocator made with [`Counting::new`].
    pub fn bytes(&self) -> usize {
        self.bytes.load(Ordering::Relaxed)
    }

    fn count(&self) {
        let counted = self.counted.load(Ordering::Relaxed);
        if counted == EVERY || (counted != OFF && counted == this_thread()) {
            self.allocations.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// [`Counting::counted`] while no allocation is counted.
const OFF: usize = 0;
/// [`Counting::counted`] while every thread's allocations are counted.
const EVERY: usize = 1;

thread_local! {
    /// A byte of each thread's own. It is initialized in place and has
    /// nothing to drop, so reaching it never allocates, even from inside the
    /// allocator.
    static MARK: u8 = const { 0 };
}

/// What tells the calling thread apart from every other thread running: the
/// address of its [`MARK`], which is neither [`OFF`] nor [`EVERY`].
fn this_thread() -> usize {
    MARK.try_with(|mark| std::ptr::from_ref(mark).addr())
        .unwrap_or(OFF)
}

impl Default for Counting {
    fn default() -> Counting {
        Counting::new()
    }
}

// SAFETY: every call is passed on to the system allocator unchanged, and the
// counters beside it never allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.count();
        // SAFETY: the caller's guarantees are passed on.
        let ptr = unsafe { System.alloc(layout) };
        if self.keep_bytes && !ptr.is_null() {
            self.bytes.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.count();
        // SAFETY: the caller's guarantees are passed on.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if self.keep_bytes && !ptr.is_null() {
            self.bytes.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        self.count();
        // SAFETY: the caller's guarantees are passed on.
        let moved = unsafe { System.realloc(ptr, layout, new_size) };
        if self.keep_bytes && !moved.is_null() {
            // The new size is added before the old one is taken away, so the
            // count never drops below the bytes still in use.
            self.bytes.fetch_add(new_size, Ordering::Relaxed);
            self.bytes.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        moved
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's guarantees are passed on.
        unsafe { System.dealloc(ptr, layout) };
        if self.keep_bytes {
            self.bytes.fetch_sub(layout.size(), Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_through_the_trait() {
        let counting = Counting::keeping_bytes();
        let layout = Layout::from_size_align(100, 8).unwrap();
        counting.start();
        // SAFETY: the layout has a non-zero size, and each block is released
        // once, with the layout it was allocated with.
        unsafe {
            let a = counting.alloc(layout);
            assert!(!a.is_null());
            assert_eq!(counting.bytes(), 100);
            let b = counting.realloc(a, layout, 300);
            assert!(!b.is_null());
            assert_eq!(counting.bytes(), 300);
            counting.dealloc(b, Layout::from_size_align(300, 8).unwrap());
        }
        assert_eq!(counting.bytes(), 0);
        assert_eq!(counting.stop(), 2);

        let plain = Counting::new();
        // SAFETY: as above.
        unsafe {
            let a = plain.alloc_zeroed(layout);
            assert!(!a.is_null());
            plain.dealloc(a, layout);
        }
        assert_eq!(plain.bytes(), 0);
        assert_eq!(plain.stop(), 0);
    }

    #[test]
    fn started_here_counts_the_calling_thread_only() {
        let counting = Counting::new();
        let one = |counting: &Counting| {
            let layout = Layout::from_size_align(64, 8).unwrap();
            // SAFETY: the layout has a non-zero size, and the block is
            // released once, with the layout it was allocated with.
            unsafe {
                let a = counting.alloc(layout);
                assert!(!a.is_null());
                counting.dealloc(a, layout);
            }
        };
        counting.start_here();
        one(&counting);
        std::thread::scope(|s| {
            s.spawn(|| one(&counting));
        });
        assert_eq!(counting.stop(), 1);

        counting.start();
        one(&counting);
        std::thread::scope(|s| {
            s.spawn(|| one(&counting));
        });
        assert_eq!(counting.stop(), 2);
    }
}
