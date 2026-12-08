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
//!
//! Threads other than the partition's read the store through a
//! [`Reader`]: each read sees one version that the store published, at a
//! position the log has committed, and none of them touches the command
//! path.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod block;
pub mod cache;
pub mod checkpoint;
pub mod damage;
pub mod disk;
pub mod erase;
pub mod filter;
pub mod footer;
pub mod format;
pub mod index;
pub mod ladder;
pub mod levels;
pub mod listing;
pub mod merge;
pub mod parity;
pub mod reader;
pub mod rule;
pub mod run;
pub mod scrub;
pub mod sealed_block;
pub mod transfer;

mod ledger;
mod mem;
#[cfg(all(test, loom))]
mod model;
mod sync;
mod tree;
mod version;

pub use disk::{DiskStore, DiskStoreConfig, DiskVersion};
pub use format::{FORMAT_VERSION, FileId, FormatError, Parity, Settings, TableSettings};
pub use mem::{
    DEVICE_RATE_ASSUMED, LOG_ROOM_FACTOR, MemStore, Watch, check_log_room, checkpoint_bound,
};
pub use reader::{
    Behind, Estimate, Expired, ExpiredReason, Page, ReadError, Reader, ReaderSettings, ReaderStats,
    Readers, Snapshot, TablesVersion, View,
};
#[cfg(not(all(test, loom)))]
pub use reader::{
    DiskSnapshot, EnforceOutcome, ExportAwareDir, ExportLease, PartitionPoolStats, ViewPool,
    ViewPoolStats,
};
pub use sealed_block::{
    BatchCompactionReport, BlockContext, BlockScope, BlockSealError, BlockSealHeader, BlockSealer,
    SEALED_BLOCK_OVERHEAD, ScopeCompactionJob, SealedBlocks, SealedCompactionOptions,
    SealedCompactionOutcome, SealedRun, SealedRunError, SealedRunImage, SetAside, ValueCompaction,
    compact_scopes_with_set_aside, compact_sealed_runs, compact_sealed_runs_with,
};
pub use version::Version;
