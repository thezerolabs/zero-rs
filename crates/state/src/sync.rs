//! The types the readers' holds are built from: the atomics, the locks and
//! the shared pointer to a hold.
//!
//! In every build but one they are the standard library's. In this crate's
//! own tests built with `--cfg loom` they are loom's instead, so that the
//! models in `crate::model` run the code of the holds as it is, and not a
//! copy of it, under every order in which their threads can take their
//! steps.
//!
//! The versions themselves are not shared through this module: a version is
//! the store's, kept by the standard library's `Arc`, and the holds decide
//! when their reference to it is let go.

#[cfg(not(all(test, loom)))]
mod types {
    pub(crate) use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering, fence};
    pub(crate) use std::sync::{Arc, Condvar, Mutex, RwLock};
}

#[cfg(all(test, loom))]
mod types {
    pub(crate) use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering, fence};
    pub(crate) use loom::sync::{Arc, Condvar, Mutex, RwLock};
}

pub(crate) use types::*;
