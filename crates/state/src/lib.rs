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
pub mod idem_store;
pub mod index;
pub mod ladder;
pub mod levels;
pub mod listing;
pub mod merge;
pub mod ns_migration;
pub mod parity;
pub mod prefix_index;
pub mod reader;
pub mod rule;
pub mod run;
pub mod scrub;
pub mod sealed_block;
pub mod timer_wheel;
pub mod transfer;

mod ledger;
mod mem;
#[cfg(all(test, loom))]
mod model;
mod sync;
mod tree;
mod version;

#[doc(hidden)]
pub use cache::{NoStoreLockGuard, forbid_store_locks, store_lock_acquisitions};
pub use disk::{DiskStore, DiskStoreConfig, DiskVersion};
pub use format::{FORMAT_VERSION, FileId, FormatError, Parity, Settings, TableSettings};
pub use idem_store::{
    CountingBloomFilter, DEFAULT_BLOOM_PARTITIONS, DEFAULT_BLOOM_SLICE_COUNTERS,
    DEFAULT_IDEM_MAX_REPLY_BYTES, DEFAULT_IDEM_PURGE_BATCH, DEFAULT_IDEM_RAM_CAPACITY,
    DEFAULT_IDEM_RAM_MAX_BYTES, DEFAULT_IDEM_TTL_MS, IDEM_EXP_END, IDEM_EXP_KEY_LEN,
    IDEM_EXP_PREFIX, IDEM_KEY_LEN, IDEM_KEY_PREFIX, IDEM_TABLE_ID, IdemHit, IdemRecord,
    TtlIdemConfig, TtlIdemStats, TtlIdempotencyStore, decode_idem_exp_key, decode_idem_key,
    derive_idem_key_32, encode_idem_exp_key, encode_idem_key, idem_table_spec,
};
pub use mem::{
    DEVICE_RATE_ASSUMED, LOG_ROOM_FACTOR, MemStore, Watch, check_log_room, checkpoint_bound,
};
pub use ns_migration::{
    DEFAULT_EXPORT_PAGE_BYTES, DEFAULT_IMPORT_BATCH_BYTES, DEFAULT_IMPORT_BATCH_ENTRIES,
    DropNamespaceReport, DroppedNamespaces, NS_DATA_HEADER_LEN, NS_DATA_PREFIX,
    NS_IMPORT_MARKER_END, NS_IMPORT_MARKER_LEN, NS_IMPORT_MARKER_PREFIX, NS_INDEX_HEADER_LEN,
    NamespaceBatchImporter, NamespaceCompactionReport, NamespaceExportConfig,
    NamespaceImportOptions, NamespaceImportReport, NamespaceMigrationError, NamespaceSnapshot,
    NamespaceSnapshotChunk, NamespaceSnapshotHeader, SealedNamespaceCompactionReport,
    SealedReclaimReport, WalDeltaEntry, WalDeltaOp, compact_dropping_namespaces,
    compact_sealed_runs_dropping_namespaces, compute_snapshot_digest, decode_ns_data_key,
    decode_ns_import_marker_key, decode_ns_index_key, decode_ns_internal_key, drop_namespace,
    encode_ns_data_key, encode_ns_data_tombstone_key, encode_ns_import_marker_key,
    encode_ns_index_key, encode_ns_internal_key, export_namespace_snapshot,
    export_namespace_snapshot_stream, export_namespace_snapshot_stream_with_budget,
    import_namespace_snapshot, import_namespace_snapshot_stream, is_namespace_importing,
    ns_data_prefix, ns_data_scope_prefix, ns_index_prefix, reclaim_dropped_sealed_runs,
    seal_namespace_key_scopes, verify_namespace_snapshot,
};
pub use prefix_index::{
    DecryptingBlocks, IDX_KEY_PREFIX, PrefixCursor, PrefixKey, PrefixMemEntry, PrefixMemTable,
    PrefixScan, PrefixScratch,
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
    DiskStoreSealing, SEALED_BLOCK_OVERHEAD, ScopeCompactionJob, SealedBlocks,
    SealedCompactionOptions, SealedCompactionOutcome, SealedCursor, SealedRun, SealedRunError,
    SealedRunImage, SetAside, ValueCompaction, ValueCompactionHook, compact_scopes_with_set_aside,
    compact_sealed_runs, compact_sealed_runs_with,
};
pub use timer_wheel::{
    DEFAULT_MAX_PREFETCH_ENTRIES, DEFAULT_PREFETCH_WINDOW_MS, DEFAULT_TIMER_BUDGET_US,
    DEFAULT_TIMER_PURGE_BATCH, DiskTimerWheel, DrainReport, TIMER_ID_INDEX_LEN,
    TIMER_ID_INDEX_PREFIX, TIMER_KEY_END, TIMER_KEY_LEN, TIMER_KEY_PREFIX, TIMER_TABLE_ID,
    TimerBudgetConfig, TimerRecord, TimerWheelConfig, decode_timer_id_key, decode_timer_key,
    decode_timer_namespace, encode_timer_id_key, encode_timer_key, timer_table_spec,
};
pub use version::Version;
#[doc(hidden)]
pub use zr_io::Dir as IoDir;
