//! Memory whose start and length are multiples of an alignment, and a pool
//! of it.
//!
//! A write or a read that bypasses the page cache (`O_DIRECT`) must use
//! memory aligned as the device asks, and the standard collections give no
//! such promise. The buffer here does, and is the only place that allocates
//! for it. The pool keeps buffers for reuse, so that a reader that takes
//! one for each read allocates only when every one it has is in use.

use std::alloc::{self, Layout};
use std::ptr::NonNull;
use std::sync::Mutex;

/// A buffer whose address and length are multiples of its alignment, all
/// zero when it is made.
pub struct AlignedBuf {
    ptr: NonNull<u8>,
    layout: Layout,
}

// SAFETY: the buffer owns its allocation outright, like a `Vec<u8>`:
// nothing else points into it, so moving it to another thread moves sole
// ownership of the bytes.
unsafe impl Send for AlignedBuf {}

impl AlignedBuf {
    /// A buffer of at least `len` bytes, all zero, whose address and length
    /// are multiples of `align`. `len` is rounded up to a multiple of
    /// `align`, and to one `align` at least, so the buffer is never empty.
    ///
    /// # Panics
    ///
    /// If `align` is not a power of two, or the rounded length overflows.
    /// Aborts, as `Vec` does, if the memory cannot be had.
    pub fn new(len: usize, align: usize) -> AlignedBuf {
        assert!(
            align.is_power_of_two(),
            "alignment {align} is not a power of two"
        );
        let size = len
            .max(1)
            .checked_next_multiple_of(align)
            .expect("aligned length overflows");
        let layout = Layout::from_size_align(size, align).expect("valid layout");
        // SAFETY: the layout's size is at least `align`, so not zero.
        let raw = unsafe { alloc::alloc_zeroed(layout) };
        let Some(ptr) = NonNull::new(raw) else {
            alloc::handle_alloc_error(layout)
        };
        AlignedBuf { ptr, layout }
    }

    /// The number of bytes, a multiple of [`AlignedBuf::align`].
    pub fn len(&self) -> usize {
        self.layout.size()
    }

    /// Whether the buffer holds no bytes: never, since it holds one
    /// alignment at least.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The alignment of the address and the length.
    pub fn align(&self) -> usize {
        self.layout.align()
    }

    /// The address of the first byte, for handing to the kernel.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    /// The bytes.
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: the allocation holds `len` initialised bytes (it was
        // zeroed and only ever written through `as_mut_slice`), lives as
        // long as `self`, and no `&mut` to it exists while `&self` does.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len()) }
    }

    /// The bytes, for writing.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as in `as_slice`, and `&mut self` makes this the only
        // reference to the bytes.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len()) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        // SAFETY: the pointer came from `alloc_zeroed` with this very layout
        // and is freed once, here.
        unsafe { alloc::dealloc(self.ptr.as_ptr(), self.layout) }
    }
}

impl std::fmt::Debug for AlignedBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlignedBuf")
            .field("len", &self.len())
            .field("align", &self.align())
            .finish()
    }
}

/// Aligned buffers of one length and alignment, kept for reuse.
///
/// A buffer taken from the pool is one given back before, which holds what
/// its last user left in it, or a new one of zeros: a reader uses only the
/// bytes a read returned into it. At most a set number are kept; one given
/// back beyond them, or of another length or alignment, is freed.
pub struct AlignedPool {
    buf_len: usize,
    align: usize,
    keep: usize,
    free: Mutex<Vec<AlignedBuf>>,
}

impl AlignedPool {
    /// A pool of buffers of `len` bytes rounded up as [`AlignedBuf::new`]
    /// rounds it, on `align`, that keeps at most `keep` of them.
    ///
    /// # Panics
    ///
    /// As [`AlignedBuf::new`], if `align` is not a power of two or the
    /// rounded length overflows.
    pub fn new(len: usize, align: usize, keep: usize) -> AlignedPool {
        assert!(
            align.is_power_of_two(),
            "alignment {align} is not a power of two"
        );
        let buf_len = len
            .max(1)
            .checked_next_multiple_of(align)
            .expect("aligned length overflows");
        AlignedPool {
            buf_len,
            align,
            keep,
            free: Mutex::new(Vec::with_capacity(keep)),
        }
    }

    /// The length of each buffer, a multiple of [`AlignedPool::align`].
    pub fn buf_len(&self) -> usize {
        self.buf_len
    }

    /// The alignment of each buffer's address and length.
    pub fn align(&self) -> usize {
        self.align
    }

    /// How many buffers the pool holds now, for the next to take.
    pub fn kept(&self) -> usize {
        self.lock().len()
    }

    /// A buffer of the pool's length and alignment: the one given back
    /// last, or a new one when the pool holds none.
    pub fn take(&self) -> AlignedBuf {
        let kept = self.lock().pop();
        kept.unwrap_or_else(|| AlignedBuf::new(self.buf_len, self.align))
    }

    /// Gives `buf` back, for a later [`AlignedPool::take`]. It is freed
    /// instead if the pool holds as many as it keeps, or if it is not of the
    /// pool's length and alignment.
    pub fn give(&self, buf: AlignedBuf) {
        if buf.len() != self.buf_len || buf.align() != self.align {
            return;
        }
        let mut free = self.lock();
        if free.len() < self.keep {
            free.push(buf);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<AlignedBuf>> {
        self.free.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl std::fmt::Debug for AlignedPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlignedPool")
            .field("buf_len", &self.buf_len)
            .field("align", &self.align)
            .field("keep", &self.keep)
            .field("kept", &self.kept())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_aligned_buffer_starts_and_ends_on_its_alignment() {
        for align in [1, 8, 512, 4096] {
            for len in [0, 1, 511, 512, 513, 4096, 10_000] {
                let b = AlignedBuf::new(len, align);
                assert_eq!(b.as_ptr().addr() % align, 0, "address for {len}/{align}");
                assert_eq!(b.len() % align, 0, "length for {len}/{align}");
                assert!(b.len() >= len.max(1));
                assert!(b.len() < len.max(1) + align);
                assert_eq!(b.align(), align);
            }
        }
    }

    #[test]
    fn an_aligned_buffer_starts_as_zeros_and_keeps_what_is_written() {
        let mut b = AlignedBuf::new(1000, 512);
        assert!(b.as_slice().iter().all(|x| *x == 0));
        for (i, x) in b.as_mut_slice().iter_mut().enumerate() {
            *x = i as u8;
        }
        assert!(b.as_slice().iter().enumerate().all(|(i, x)| *x == i as u8));
    }

    #[test]
    fn an_aligned_buffer_can_go_to_another_thread() {
        let mut b = AlignedBuf::new(64, 64);
        b.as_mut_slice()[63] = 9;
        let back = std::thread::spawn(move || b.as_slice()[63]).join().unwrap();
        assert_eq!(back, 9);
    }

    #[test]
    #[should_panic(expected = "not a power of two")]
    fn an_alignment_that_is_not_a_power_of_two_is_refused() {
        let _ = AlignedBuf::new(10, 3);
    }

    #[test]
    fn a_pooled_buffer_is_of_the_pools_length_and_alignment() {
        for (len, align) in [
            (0, 512),
            (1, 512),
            (16_384, 4096),
            (16_385, 4096),
            (100, 64),
        ] {
            let pool = AlignedPool::new(len, align, 2);
            assert_eq!(pool.align(), align);
            assert_eq!(pool.buf_len() % align, 0);
            assert!(pool.buf_len() >= len.max(1) && pool.buf_len() < len.max(1) + align);
            let b = pool.take();
            assert_eq!((b.len(), b.align()), (pool.buf_len(), align));
            assert_eq!(b.as_ptr().addr() % align, 0);
            assert!(!b.is_empty());
        }
    }

    #[test]
    fn a_pool_gives_back_what_it_was_given_and_keeps_no_more_than_it_may() {
        let pool = AlignedPool::new(4096, 512, 2);
        let (mut a, b, c) = (pool.take(), pool.take(), pool.take());
        assert_eq!(pool.kept(), 0);
        a.as_mut_slice()[7] = 7;
        let at = a.as_ptr();
        pool.give(a);
        pool.give(b);
        pool.give(c);
        assert_eq!(pool.kept(), 2, "the third is freed");
        // The last one given back comes first, as its user left it.
        let again = pool.take();
        let first = pool.take();
        assert_eq!(first.as_ptr(), at);
        assert_eq!(first.as_slice()[7], 7);
        drop(again);
        // One of another length or alignment is freed, not kept.
        pool.give(AlignedBuf::new(8192, 512));
        pool.give(AlignedBuf::new(4096, 1024));
        assert_eq!(pool.kept(), 0);
        pool.give(first);
        assert_eq!(pool.kept(), 1);
    }

    #[test]
    fn a_pool_is_shared_by_threads() {
        let pool = std::sync::Arc::new(AlignedPool::new(512, 512, 4));
        let threads: Vec<_> = (0..4)
            .map(|i| {
                let pool = pool.clone();
                std::thread::spawn(move || {
                    for _ in 0..8 {
                        let mut b = pool.take();
                        b.as_mut_slice()[0] = i;
                        pool.give(b);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(pool.kept() >= 1 && pool.kept() <= 4);
    }
}
