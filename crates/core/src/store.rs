//! Storage interfaces beside the log: snapshots, views, blobs and sinks.

use std::fmt;
use std::sync::Arc;

use crate::app::App;
use crate::error::{SinkError, StoreError};
use crate::ids::{Lsn, PartitionId, Timestamp};

/// Holds snapshots of one partition's state, so a restart does not have to
/// replay the whole log.
///
/// A snapshot is never ahead of the log: it is saved only for a position that
/// is already durable there. `save` returns only once the snapshot is durable
/// and has replaced the previous one atomically, so a crash at any moment
/// leaves either the old snapshot or the new one, never a mix.
pub trait SnapshotStore: Send + 'static {
    /// Saves a snapshot taken at `lsn`.
    fn save(&mut self, lsn: Lsn, bytes: &[u8]) -> Result<(), StoreError>;

    /// The newest snapshot that reads back intact, if any.
    fn latest(&mut self) -> Result<Option<(Lsn, Vec<u8>)>, StoreError>;
}

/// Changes to a view, gathered while projecting facts.
#[derive(Clone, Debug, Default)]
pub struct ViewBatch {
    /// Keys to set, with their values. A later entry for a key wins.
    pub puts: Vec<(Vec<u8>, Vec<u8>)>,
    /// Keys to remove. Removals are applied after the puts of the same batch.
    pub deletes: Vec<Vec<u8>>,
}

impl ViewBatch {
    /// An empty batch.
    pub fn new() -> ViewBatch {
        ViewBatch::default()
    }

    /// Sets `key` to `value`.
    pub fn put(&mut self, key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) {
        self.puts.push((key.into(), value.into()));
    }

    /// Removes `key`.
    pub fn delete(&mut self, key: impl Into<Vec<u8>>) {
        self.deletes.push(key.into());
    }

    /// Whether the batch changes nothing.
    pub fn is_empty(&self) -> bool {
        self.puts.is_empty() && self.deletes.is_empty()
    }

    /// Empties the batch and keeps its buffers.
    pub fn clear(&mut self) {
        self.puts.clear();
        self.deletes.clear();
    }
}

/// A key-value store for a read model built from facts.
///
/// The one rule: a batch and its checkpoint are written in the same atomic
/// write. After a crash the store holds either all of a batch together with
/// its checkpoint, or none of it. That is what lets a projection resume from
/// `checkpoint()` without applying a fact twice or skipping one.
pub trait ViewStore: Send + 'static {
    /// The position up to which facts have been applied.
    fn checkpoint(&self) -> Lsn;

    /// Applies `batch` and moves the checkpoint to `checkpoint`, atomically
    /// and durably.
    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError>;

    /// The value for `key`, if any.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError>;

    /// Calls `visit` with every entry whose key starts with `prefix`, in key
    /// order, until it returns `false`.
    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError>;

    /// A reader of this view for other threads, which a commit does not hold
    /// up while it writes and syncs. It sees a batch, together with its
    /// checkpoint, only once the batch is durable, as the store's own reads
    /// do.
    ///
    /// The default is none. The view is then read under the same lock as its
    /// commits, so a read waits for any commit in progress.
    fn reader(&self) -> Option<Arc<dyn ViewReader>> {
        None
    }
}

/// Reads a view from any thread while its store goes on taking commits. A
/// store hands one out with [`ViewStore::reader`].
pub trait ViewReader: Send + Sync + 'static {
    /// The position up to which facts have been applied.
    fn checkpoint(&self) -> Lsn;

    /// The value for `key`, if any.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError>;

    /// Calls `visit` with every entry whose key starts with `prefix`, in key
    /// order, until it returns `false`. A commit that is ready to show its
    /// batch may wait until `visit` is done, so `visit` should be quick, and
    /// it must not read the same view.
    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError>;
}

/// Builds a read model from committed facts, away from the partition cores.
pub trait Projection<A: App>: Send + 'static {
    /// A stable name, used for the projection's files.
    fn name(&self) -> &str;

    /// Turns one committed fact into changes to the view.
    fn project(&mut self, lsn: Lsn, at: Timestamp, key: &[u8], fact: &A::Fact, out: &mut ViewBatch);
}

/// The name of a stored blob: the SHA-256 of its content, and its length.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct BlobRef {
    /// SHA-256 of the content.
    pub hash: [u8; 32],
    /// Length of the content in bytes.
    pub len: u64,
}

impl BlobRef {
    /// The hash as 64 lowercase hex digits.
    pub fn hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in self.hash {
            s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
            s.push(char::from_digit((b & 15) as u32, 16).unwrap());
        }
        s
    }

    /// Parses 64 hex digits and a length.
    pub fn from_hex(hex: &str, len: u64) -> Option<BlobRef> {
        let h = hex.as_bytes();
        if h.len() != 64 {
            return None;
        }
        let mut hash = [0u8; 32];
        for (i, pair) in h.chunks(2).enumerate() {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            hash[i] = (hi * 16 + lo) as u8;
        }
        Some(BlobRef { hash, len })
    }
}

impl fmt::Display for BlobRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.hex(), self.len)
    }
}

/// Identifies a blob being written.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct BlobWriteId(pub u64);

/// Stores bodies that are too large for the log, named by their content.
///
/// `finish` returns only once the blob is durable under its final name, so a
/// command that names a blob can always be written after it.
pub trait BlobStore: Send + 'static {
    /// Starts a new blob.
    fn begin(&mut self) -> Result<BlobWriteId, StoreError>;
    /// Appends bytes to a blob being written.
    fn write(&mut self, id: BlobWriteId, data: &[u8]) -> Result<(), StoreError>;
    /// Makes the blob durable and returns its name.
    fn finish(&mut self, id: BlobWriteId) -> Result<BlobRef, StoreError>;
    /// Abandons a blob being written.
    fn abort(&mut self, id: BlobWriteId);
    /// Whether the store holds the blob.
    fn contains(&self, blob: &BlobRef) -> Result<bool, StoreError>;
    /// Reads from a stored blob at `offset` into `buf`. Returns the number of
    /// bytes read, which is zero at the end.
    fn read(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError>;
    /// Another handle onto the same store, for another thread to use at the
    /// same time as this one, or `None` if the store cannot give one. What
    /// one handle stores, every other can read. A write in progress may
    /// belong to the handle that began it.
    ///
    /// The default is `None`: a store that cannot be used from two threads
    /// at once.
    fn share(&self) -> Option<Box<dyn BlobStore>> {
        None
    }
}

/// One committed record, as a sink sees it. Facts are in their encoded form.
#[derive(Clone, Debug)]
pub struct Committed<'a> {
    /// The partition the record is in.
    pub partition: PartitionId,
    /// The record's position.
    pub lsn: Lsn,
    /// The time stamped on the record.
    pub at: Timestamp,
    /// The routing key of the command that caused it.
    pub key: &'a [u8],
    /// The record's facts, each as the application encoded it.
    pub facts: Vec<&'a [u8]>,
}

/// Delivers committed facts to something outside: a file, a queue, a
/// database, a webhook.
///
/// A sink runs on a worker thread and may block. It is given records in order
/// for each partition and must remember how far it got: after `deliver`
/// returns `Ok`, `position` must report at least the last position of that
/// batch, also after a restart. Delivery is at least once, so a sink must
/// tolerate seeing a record again.
pub trait Sink: Send + 'static {
    /// A stable name, used in logs and metrics.
    fn name(&self) -> &str;

    /// The last position delivered for `partition`, or zero.
    fn position(&mut self, partition: PartitionId) -> Result<Lsn, SinkError>;

    /// Delivers a batch of records from one partition.
    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_ref_hex_round_trip() {
        let mut hash = [0u8; 32];
        for (i, b) in hash.iter_mut().enumerate() {
            *b = (i * 7 + 3) as u8;
        }
        let r = BlobRef { hash, len: 12345 };
        let hex = r.hex();
        assert_eq!(hex.len(), 64);
        assert_eq!(BlobRef::from_hex(&hex, 12345), Some(r));
        assert_eq!(BlobRef::from_hex("zz", 1), None);
        assert_eq!(BlobRef::from_hex(&hex[..62], 1), None);
    }
}
