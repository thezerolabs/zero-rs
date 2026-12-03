//! A view store for a view larger than memory: its front.
//!
//! The front is what takes a commit: a journal on disk, a table in memory
//! of bounded size, and the rules that keep both bounded whatever stands
//! behind them. What stands behind is an ordered store of keys and values
//! reached through one seam, which says nothing of files: the front hands
//! it a full table, sorted, and lets go of the table and of the journal
//! that covered it once that store holds the table durably.
//!
//! * A commit is one write to the journal and one sync, then a change of
//!   the table in memory. Its size does not depend on the size of the view.
//! * The journal keeps every commit the store behind does not hold. Opening
//!   reads it and puts those commits back into the table; nothing is ever
//!   cut from it, and what cannot be the trace of a crash is reported as
//!   damage with its place.
//! * Memory is bounded by the settings: one table that takes commits and at
//!   most one that is handed on. A commit that would need a third waits for
//!   the store behind, and the wait is counted.
//! * Damage is told by name. Once it is found, every call is refused with
//!   one text that says where it is.
//!
//! Here the store behind is one kept in memory ([`MemBackDisk`]), which a
//! test holds across a crash as a disk holds its files.

mod back;
mod config;
mod journal;
mod mark;
mod mem_back;
mod reader;
mod store;
mod table;

pub use config::DiskViewConfig;
pub use mem_back::MemBackDisk;
pub use store::{DiskViewStats, DiskViewStore};
