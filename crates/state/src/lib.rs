//! zero-rs state: the store of a partition's tables.
//!
//! The standby is its only writer. It applies each committed record, and
//! publishes versions: a position and the tables as they were there, which
//! never change after. The engine, loaders and readers read versions; the
//! partition thread never takes a lock of the store.
//!
//! This crate holds the store in memory ([`MemStore`]): every table is an
//! ordered tree whose nodes are shared by reference count, so a version is
//! one reference for each table, and a write copies only the nodes a
//! version still shares. Its checkpoint is written whole, inside the
//! kernel's part of the state; [`check_log_room`] and [`checkpoint_bound`]
//! say where that stops being enough.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod mem;
mod tree;
mod version;

pub use mem::{
    DEVICE_RATE_ASSUMED, LOG_ROOM_FACTOR, MemStore, Watch, check_log_room, checkpoint_bound,
};
pub use version::Version;
