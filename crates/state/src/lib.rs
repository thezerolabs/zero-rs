//! The store of a partition's state, and the readers that see it at a
//! committed position.
//!
//! Threads other than the partition's read the store through a
//! [`Reader`]: each read sees one version that the store published, at a
//! position the log has committed, and none of them touches the command
//! path.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(all(test, loom))]
mod model;
pub mod reader;
mod sync;

pub use reader::{
    Behind, Estimate, Expired, ExpiredReason, KeyRange, Page, ReadError, Reader, ReaderSettings,
    ReaderStats, Readers, Snapshot, TableId, View,
};
