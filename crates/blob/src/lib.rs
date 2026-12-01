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
//! one. It checks everything it reads back: a damaged, cut-off or hostile
//! file produces an error, never a panic and never wrong bytes.
//!
//! When a write or a sync fails, the store stops and refuses every later
//! change with an error. It never syncs again in the hope of a better
//! answer. The way forward is to open the store again.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod file;
pub mod mem;
pub mod scope;

pub use file::{BlobConfig, FileBlobStore, MAX_BLOB_BYTES};
pub use mem::MemBlobStore;
pub use scope::{BlobScope, BlobSecret, MIN_SECRET_BYTES};
