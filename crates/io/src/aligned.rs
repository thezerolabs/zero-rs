//! Memory whose start and length are multiples of an alignment.
//!
//! A write that bypasses the page cache (`O_DIRECT`) must come from memory
//! aligned as the device asks, and the standard collections give no such
//! promise. The buffer here does, and is the only place that allocates for
//! it.

use std::alloc::{self, Layout};
use std::ptr::NonNull;

/// A zeroed buffer whose address and length are multiples of its
/// alignment.
pub(crate) struct AlignedBuf {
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
    pub(crate) fn new(len: usize, align: usize) -> AlignedBuf {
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
    pub(crate) fn len(&self) -> usize {
        self.layout.size()
    }

    /// The alignment of the address and the length.
    pub(crate) fn align(&self) -> usize {
        self.layout.align()
    }

    /// The address of the first byte, for handing to the kernel.
    pub(crate) fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    /// The bytes.
    #[cfg(test)]
    pub(crate) fn as_slice(&self) -> &[u8] {
        // SAFETY: the allocation holds `len` initialised bytes (it was
        // zeroed and only ever written through `as_mut_slice`), lives as
        // long as `self`, and no `&mut` to it exists while `&self` does.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len()) }
    }

    /// The bytes, for writing.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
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
}
