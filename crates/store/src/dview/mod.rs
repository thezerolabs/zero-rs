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
//!   The header of the journal's next segment is written and synced by a
//!   step of the owner's; a commit that goes on to a segment whose header
//!   no step wrote writes and syncs that header first.
//! * The journal keeps every commit the store behind does not hold. Opening
//!   reads it and puts those commits back into the table; nothing is ever
//!   cut from it, and what cannot be the trace of a crash is reported as
//!   damage with its place.
//! * Memory is bounded by the settings: one table that takes commits and at
//!   most one that is handed on. A commit that would need a third waits for
//!   the store behind, and the wait is counted.
//! * Damage is recorded in the view's directory by whoever finds it, before
//!   the error is returned. A view that is marked so is refused by name,
//!   call by call, in that run and after every later open, until an
//!   operator has repaired it.
//!
//! Here the store behind is one kept in memory ([`MemBackDisk`]), which a
//! test holds across a crash as a disk holds its files. The tests of the
//! front are written over any store behind that is [`BackUnderTest`], and
//! the one kept in memory is one.

mod back;
pub mod block;
mod config;
pub mod filter;
mod journal;
mod mark;
mod mem_back;
mod reader;
pub mod run;
mod store;
mod table;
mod under_test;

pub use config::DiskViewConfig;
pub use mem_back::MemBackDisk;
pub use store::{DiskViewStats, DiskViewStore};
pub use under_test::BackUnderTest;
