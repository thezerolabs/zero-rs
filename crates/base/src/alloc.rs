//! The system allocator with counters, for tests and benchmarks.
//!
//! A test or a benchmark binary installs [`Counting`] with
//! `#[global_allocator]` to count allocations or to see how many bytes are in
//! use. No library installs it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// The system allocator, counting the allocations made while counting is on
/// and, when made with [`Counting::keeping_bytes`], the bytes in use.
///
/// Counting allocations costs one load of a flag that stays off until
/// [`Counting::start`]. Keeping the bytes in use costs an atomic addition on
/// every allocation and every release, so [`Counting::new`] does not keep
/// them.
#[derive(Debug)]
pub struct Counting {
    counting: AtomicBool,
    allocations: AtomicU64,
    keep_bytes: bool,
    bytes: AtomicUsize,
}

impl Counting {
    /// An allocator that counts allocations while counting is on.
    pub const fn new() -> Counting {
        Counting {
            counting: AtomicBool::new(false),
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

    /// Starts counting allocations, from zero.
    pub fn start(&self) {
        self.allocations.store(0, Ordering::Relaxed);
        self.counting.store(true, Ordering::Relaxed);
    }

    /// Stops counting allocations. Returns how many were made, by any
    /// thread, since [`Counting::start`]; a reallocation counts as one.
    pub fn stop(&self) -> u64 {
        self.counting.store(false, Ordering::Relaxed);
        self.allocations.load(Ordering::Relaxed)
    }

    /// The bytes allocated and not yet released, by every thread. Always zero
    /// for an allocator made with [`Counting::new`].
    pub fn bytes(&self) -> usize {
        self.bytes.load(Ordering::Relaxed)
    }

    fn count(&self) {
        if self.counting.load(Ordering::Relaxed) {
            self.allocations.fetch_add(1, Ordering::Relaxed);
        }
    }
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
}
