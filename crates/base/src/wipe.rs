//! A value whose bytes are overwritten with zeros when it is dropped, for
//! keys.
//!
//! [`Wiped`] holds a value in place and, when it is dropped, writes zeros
//! over every byte of it with volatile writes, which the optimiser keeps.
//! The value's own drop never runs, so it must have none: that is checked
//! when the wrapper is made, and a type with drop glue does not compile.
//!
//! ```
//! use zero_rs_base::wipe::Wiped;
//!
//! let key = Wiped::new([7u8; 32]);
//! assert_eq!(key[0], 7);
//! // Here the 32 bytes are overwritten with zeros.
//! drop(key);
//! ```
//!
//! ```compile_fail
//! use zero_rs_base::wipe::Wiped;
//!
//! // A `String` keeps its bytes elsewhere and must be dropped to free them.
//! let _ = Wiped::new(String::from("secret"));
//! ```
//!
//! What it wipes, and what it cannot:
//!
//! * It wipes the bytes of the value where the wrapper holds it. Box the
//!   wrapper when it lives in a collection, so that growing or shrinking the
//!   collection moves a pointer and not the value.
//! * A move copies a value's bytes and leaves the old ones where they were.
//!   The copies made while the value was built and moved into the wrapper,
//!   on the stack or in registers, are not wiped. Neither is anything the
//!   value points to, which is why it may own nothing that needs dropping.
//! * The operating system may have written the page to swap, or into a core
//!   dump, before it was wiped.

use std::mem::{ManuallyDrop, needs_drop, size_of};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{Ordering, compiler_fence};

/// A value whose bytes are overwritten with zeros when it is dropped. See
/// the [module](self) for what that covers.
#[repr(transparent)]
pub struct Wiped<T> {
    value: ManuallyDrop<T>,
}

impl<T> Wiped<T> {
    /// Wraps `value`. Does not compile for a type that needs dropping.
    pub const fn new(value: T) -> Wiped<T> {
        const {
            assert!(
                !needs_drop::<T>(),
                "a wiped value is never dropped, so it must not need dropping"
            );
        }
        Wiped {
            value: ManuallyDrop::new(value),
        }
    }
}

impl<T> Deref for Wiped<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> DerefMut for Wiped<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.value
    }
}

impl<T: Clone> Clone for Wiped<T> {
    /// A copy that is wiped when it is dropped, as this one is.
    fn clone(&self) -> Wiped<T> {
        Wiped::new(T::clone(&self.value))
    }
}

impl<T> Drop for Wiped<T> {
    fn drop(&mut self) {
        let start = (&raw mut self.value).cast::<u8>();
        for at in 0..size_of::<T>() {
            // SAFETY: `start` is made from the unique borrow of this
            // wrapper's own field, so each of its `size_of::<T>()` bytes may
            // be written, and a `u8` needs no alignment. The field is a
            // `ManuallyDrop`, and this is the wrapper's drop: after it the
            // bytes are neither read as a `T` nor dropped, so the zeros never
            // have to be a valid `T`.
            unsafe { start.add(at).write_volatile(0) };
        }
        // Keeps the writes from being moved past the memory's release.
        compiler_fence(Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use std::mem::ManuallyDrop;
    use std::slice;

    use super::*;

    /// Shaped like a key schedule: a table, a word and a reference, so that
    /// a wipe leaves a value that is not valid as itself.
    #[derive(Clone, Debug, PartialEq)]
    struct Schedule {
        rounds: [u32; 60],
        count: u8,
        name: &'static str,
    }

    fn schedule() -> Schedule {
        Schedule {
            rounds: [0xA5A5_A5A5; 60],
            count: 14,
            name: "aes-256",
        }
    }

    /// The bytes of `place` once the wrapper in it has been dropped.
    fn dropped_bytes(place: &mut ManuallyDrop<Wiped<Schedule>>) -> Vec<u8> {
        // SAFETY: `place` holds a wrapper that is dropped here once, and is
        // only read as bytes after that.
        unsafe { ManuallyDrop::drop(place) };
        // SAFETY: the wrapper is `repr(transparent)` over the schedule, so
        // `place` spans `size_of::<Schedule>()` bytes, every one of which the
        // drop has just written, padding included; reading them as bytes
        // reads no `Schedule`.
        let bytes = unsafe {
            slice::from_raw_parts((&raw const *place).cast::<u8>(), size_of::<Schedule>())
        };
        bytes.to_vec()
    }

    #[test]
    fn a_wrapped_value_reads_and_changes_as_itself() {
        let mut wiped = Wiped::new(schedule());
        assert_eq!(*wiped, schedule());
        wiped.count = 10;
        assert_eq!(wiped.count, 10);
        assert_eq!(wiped.name, "aes-256");
    }

    #[test]
    fn every_byte_is_zero_once_dropped() {
        assert_eq!(size_of::<Wiped<Schedule>>(), size_of::<Schedule>());
        let mut place = ManuallyDrop::new(Wiped::new(schedule()));
        assert_eq!(place.rounds[59], 0xA5A5_A5A5);
        let bytes = dropped_bytes(&mut place);
        assert_eq!(bytes.len(), size_of::<Schedule>());
        assert!(bytes.iter().all(|&byte| byte == 0), "{bytes:?}");
    }

    #[test]
    fn a_copy_is_its_own_value_and_is_wiped_on_its_own() {
        let mut first = ManuallyDrop::new(Wiped::new(schedule()));
        let mut second = ManuallyDrop::new(Wiped::clone(&first));
        second.count = 1;
        assert_eq!(first.count, 14);
        assert!(dropped_bytes(&mut second).iter().all(|&byte| byte == 0));
        // The first is untouched by the copy's wipe.
        assert_eq!(**first, schedule());
        assert!(dropped_bytes(&mut first).iter().all(|&byte| byte == 0));
    }

    #[test]
    fn a_boxed_wrapper_is_wiped_where_it_lives() {
        let mut boxed = Box::new(ManuallyDrop::new(Wiped::new(schedule())));
        assert!(dropped_bytes(&mut boxed).iter().all(|&byte| byte == 0));
    }
}
