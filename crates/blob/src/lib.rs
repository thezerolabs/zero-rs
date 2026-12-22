//! Content-addressed blob store for bodies too large for the log.
//!
//! By default a blob is named by the SHA-256 of its content together with
//! its length, so the same content always gets the same name and is stored
//! once. A store can instead keep blobs apart by tenant, with names derived
//! from the content by a key of the tenant's: see [`scope`].
//!
//! A store can also stage blobs: keep one only until an expiry unless it is
//! pinned before. The runtime does so for an application that reports the
//! blobs its facts name.
//!
//! * [`FileBlobStore`] keeps each blob as a file, spread over 256
//!   directories by the first byte of its name. See [`mod@file`] for the
//!   layout and the file format.
//! * [`MemBlobStore`] is the same interface with nothing behind it but
//!   memory.
//!
//! The file-backed store reaches storage only through [`zr_io::Dir`] and
//! [`zr_io::File`], so it runs unchanged on a real disk and on the simulated
//! one.
//!
//! What it checks, and when:
//!
//! * When a blob is stored, the SHA-256 that names it is worked out from
//!   the bytes the store is given. Before the name is given, the bytes
//!   written are read back and compared with them by a CRC-32C, unless
//!   [`BlobConfig::read_back`] is turned off.
//! * Every read checks the length of the file and its header against the
//!   name asked for, and the CRC-32C of each chunk it returns bytes from.
//!   A damaged or cut-off file produces an error, never a panic and never
//!   wrong bytes.
//! * The SHA-256 is not worked out again when a blob is read, unless
//!   [`BlobConfig::verify_on_read`] is set (default `false`). Without it, a
//!   file that someone wrote on purpose, with other content under the blob's
//!   name and checksums to match, is read as the blob. With it, a handle
//!   works the SHA-256 out again when it first reads from a file it has
//!   opened, before it returns any byte, and such a file produces an error.
//! * The background scrub ([`zr_core::BlobStore::scrubber`]) and
//!   [`verify_blobs`] always verify the SHA-256 of every committed blob
//!   against its header hash, whether [`BlobConfig::verify_on_read`] is set
//!   or not.
//!
//! When a write or a sync fails, the store stops and refuses every later
//! change with an error. It never syncs again in the hope of a better
//! answer. The way forward is to open the store again. Out-of-space
//! (`ENOSPC` / `EDQUOT`) while creating or writing an unnamed temporary
//! upload file before its sync is the exception: that upload is aborted
//! with [`zr_core::StoreError::Full`] and the store stays open.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod crc;
pub mod file;
pub mod mem;
pub mod off_wal;
pub(crate) mod pins;
pub mod scope;
pub mod watermark;

pub use file::{
    BlobConfig, BlobFinding, BlobReport, FileBlobStore, MAX_BLOB_BYTES, StreamSha256, TenantUse,
    verify_blobs,
};
pub use mem::MemBlobStore;
pub use off_wal::{
    BlobRef, ContentAddressedBlobStore, MemOffWalBlobStore, OFF_WAL_BLOB_HEADER_LEN,
    OffWalBlobError, OffWalBlobReader, OffWalBlobSink, OffWalBlobSource,
};
pub use scope::{BlobScope, BlobSecret, MIN_SECRET_BYTES};
pub use watermark::{
    BlobCacheEvictor, BlobCacheStats, BlobEvictionReport, BlobWatermarkError, BlobWatermarkPolicy,
    DEFAULT_BLOB_EVICT_TARGET_PCT, DEFAULT_BLOB_SHED_PCT, DEFAULT_BLOB_WARN_PCT,
    EvictableBlobCache, WatermarkedBlobStore, on_disk_blob_bytes,
};
