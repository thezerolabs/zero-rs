//! Wire messages and settings for copying blob bodies between the replicas of
//! a partition's group.

mod config;
mod message;

pub use config::BlobConfig;
pub use message::{BlobBody, BlobMessage, BlobName};

use zr_core::BlobRef;

/// Canonical ordering key for blob references in a page of names: name bytes,
/// then content length.
pub(crate) fn key(blob: &BlobRef) -> (&[u8; 32], u64) {
    (&blob.hash, blob.len)
}
