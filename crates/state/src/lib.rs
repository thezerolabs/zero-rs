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
//!
//! The store on disk keeps a partition's tables in run files, sorted and
//! written once, each named by its place ([`FileId`]). A run file is a row
//! of checked blocks: data blocks in key order ([`block`]), blocks of range
//! deletions, a filter for each table cut into parts ([`filter`]), an index
//! ([`index`]) and a footer ([`footer`]) that names every block's checksum,
//! with the settings fixed when the store was formatted ([`format`](mod@format)).
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod block;
pub mod cache;
pub mod filter;
pub mod footer;
pub mod format;
pub mod index;
pub mod listing;
pub mod parity;
pub mod run;

mod mem;
mod tree;
mod version;

pub use format::{FORMAT_VERSION, FileId, FormatError, Parity, Settings, TableSettings};
pub use mem::{
    DEVICE_RATE_ASSUMED, LOG_ROOM_FACTOR, MemStore, Watch, check_log_room, checkpoint_bound,
};
pub use version::Version;
