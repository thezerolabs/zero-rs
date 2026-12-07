//! Wire messages, settings and sans-IO state machine for copying blob bodies
//! between the replicas of a partition's group.

mod config;
mod copier;
mod message;

pub use config::BlobConfig;
pub use copier::{
    BlobCopier, BlobCounters, BlobDone, BlobMembers, BlobOp, BlobOpId, BlobOutput, BlobRead,
    BlobStart, BlobStat, BlobWholeQuestion, retired_blob_notice,
};
pub use message::{BlobBody, BlobMessage, BlobName};

use zr_core::BlobRef;

/// Canonical ordering key for blob references in a page of names: name bytes,
/// then content length.
pub(crate) fn key(blob: &BlobRef) -> (&[u8; 32], u64) {
    (&blob.hash, blob.len)
}
