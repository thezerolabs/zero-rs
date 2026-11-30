//! Padding that keeps a value on cache lines of its own.

use std::ops::{Deref, DerefMut};

/// Aligns a value to 128 bytes so that two of them never share a cache line.
///
/// 128 covers the 64-byte lines of x86-64 with its adjacent-line prefetcher
/// and the 128-byte lines of some arm64 cores.
#[derive(Debug, Default)]
#[repr(align(128))]
pub struct CachePadded<T>(pub T);

impl<T> CachePadded<T> {
    /// Wraps a value.
    pub const fn new(value: T) -> CachePadded<T> {
        CachePadded(value)
    }
}

impl<T> Deref for CachePadded<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for CachePadded<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}
