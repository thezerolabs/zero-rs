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
//! The store opens over immutable on-disk sorted runs and a sequential
//! manifest via [`DiskViewStore::open_runs`], or (under `feature = "simulator"`)
//! over an in-memory backend (`MemBackDisk`) via `DiskViewStore::open`. The
//! generic tests of the front run against any backend implementing
//! `BackUnderTest`, including both `MemBackDisk` and `RunsUnderTest`.

mod back;
pub mod backup;
pub mod block;
mod cache;
pub mod check;
mod config;
pub mod filter;
mod iter;
mod journal;
mod levels;
pub mod manifest;
mod mark;
#[cfg(any(test, feature = "simulator"))]
mod mem_back;
mod merge;
mod pace;
mod reader;
pub mod restore;
pub mod run;
mod runs;
mod state_back;
mod store;
mod table;
#[cfg(any(test, feature = "simulator"))]
mod under_test;
mod version;

pub use back::LogAnchor;
pub use backup::{
    BackupRecord, BackupRecordError, BackupResult, BackupTicket, DiskViewHandle, backup_dir_name,
    is_complete_backup, list_complete_backups, parse_backup_dir_name,
};
pub use cache::{DEFAULT_CACHE_BYTES, DEFAULT_CACHE_META_SHARE, DEFAULT_OPEN_FILES};
pub use check::{CheckFileKind, CheckFinding, CheckReport, LogPositionConfirmation};
pub use config::DiskViewConfig;
pub use levels::{DEFAULT_LEVEL_RATIO, DEFAULT_LEVEL0_RUNS};
#[cfg(any(test, feature = "simulator"))]
#[doc(hidden)]
pub use mem_back::MemBackDisk;
pub use pace::DEFAULT_PACE;
pub use restore::{LogOracle, PEER_AHEAD_GUIDANCE, RestorePath, RestoreReport, StaticLogOracle};
pub use run::RunCheckCounts;
pub use runs::DEFAULT_L0_STOP;
#[cfg(any(test, feature = "simulator"))]
#[doc(hidden)]
pub use runs::RunsUnderTest;
#[cfg(any(test, feature = "simulator"))]
#[doc(hidden)]
pub use state_back::StateRunsUnderTest;
pub use state_back::StateViewResources;
pub use store::{DiskViewStats, DiskViewStore};
#[cfg(any(test, feature = "simulator"))]
#[doc(hidden)]
pub use under_test::BackUnderTest;
