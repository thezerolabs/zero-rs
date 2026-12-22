//! File-backed snapshot store and view store with checkpoints written in the same write.
//!
//! * [`FileSnapshotStore`] keeps each snapshot of a partition's state as one
//!   file and replaces the newest atomically. See [`snapshot`] for the file
//!   format.
//! * [`FileViewStore`] keeps a read model in memory and makes every batch,
//!   together with its checkpoint, durable in a journal with a single write.
//!   See [`view`] for the file formats.
//! * [`DiskViewStore`] keeps a read model larger than memory in bounded tables
//!   in memory, a journal on disk, and immutable sorted runs behind a
//!   sequential manifest, with durable damage marking, hard-linked backups,
//!   uncached integrity checks, and offline restore paths. See [`dview`].
//! * [`MemSnapshotStore`] and [`MemViewStore`] are the same interfaces with
//!   nothing behind them but memory.
//! * [`BatchStore`](batches::BatchStore) keeps one replica's log of the
//!   replicated cluster, a file per batch, and its superblock. See
//!   [`batches`].
//! * [`SegmentStore`](segments::SegmentStore) keeps the same log in
//!   segments made ahead and written in place. Both the simulated cluster and
//!   the replicated runtime (`GroupConfig::with_segments`) can run on it;
//!   [`BatchStore`](batches::BatchStore) stays the default. See [`segments`].
//!
//! The file-backed stores reach storage only through [`zr_io::Dir`] and
//! [`zr_io::File`], so they run unchanged on a real disk and on the
//! simulated one. They treat everything they read back as untrusted: a
//! damaged, cut-off or hostile file produces an error or a documented
//! fallback, never a panic.
//!
//! Both follow one rule after a failure. When a write or a sync fails, the
//! store stops and refuses every later change with an error. It never syncs
//! an unverified write again in place, because a sync that succeeds after
//! one that failed says nothing about the data the failed one covered. The
//! sole exception is a first failed directory sync of a single-batch append,
//! replace, or overwrite (`BatchStore` and `SegmentStore`'s park), which
//! records `doubt.mark` and rewrites, syncs, and renames a fresh `.part`
//! file once before stopping on any second failure (counted in
//! `stats().retried`, D835). The way forward after a stop is to open the
//! store again, which reads back what the files really hold.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod batches;
pub mod block;
pub mod dview;
pub mod mem;
pub mod segments;
pub mod snapshot;
mod util;
pub mod view;

pub use dview::{
    BackupRecord, BackupResult, BackupTicket, CheckFileKind, CheckFinding, CheckReport,
    DiskViewConfig, DiskViewHandle, DiskViewStats, DiskViewStore, LogAnchor, LogOracle,
    LogPositionConfirmation, PEER_AHEAD_GUIDANCE, RestorePath, RestoreReport, StateViewResources,
    StaticLogOracle,
};
pub use mem::{MemSnapshotStore, MemViewStore};
pub use snapshot::{
    DEFAULT_KEEP, DEFAULT_MAX_SNAPSHOT_BYTES, FileSnapshotStore, SnapshotReport,
    latest_intact_snapshot, verify_snapshots,
};
pub use util::{ReplicaLogReport, StoreFinding};
#[doc(hidden)]
pub use view::scan_copied_view;
pub use view::{FileViewStore, MAX_BATCH_BYTES, ViewConfig, ViewReport, verify_view};
