//! The settings of a view store larger than memory.

use zr_core::{PartitionId, StoreError};

use crate::view::MAX_BATCH_BYTES;

/// Settings of a [`DiskViewStore`](super::DiskViewStore).
///
/// The limits on keys, values and batches and the size of a scan's page
/// mean what they mean in [`ViewConfig`](crate::ViewConfig). A batch,
/// a key or a value over its limit is refused before anything is written,
/// and the refusal does not stop the store.
#[derive(Clone, Debug)]
pub struct DiskViewConfig {
    /// The longest key a batch may put or delete, in bytes. Default 4096.
    pub max_key_bytes: usize,
    /// The longest value a batch may put, in bytes. Default 16 MiB.
    pub max_value_bytes: usize,
    /// The largest batch, measured as the payload of its journal record: 16
    /// bytes, plus 8 bytes and the key and value for each put, plus 4 bytes
    /// and the key for each delete. Default 64 MiB; at most
    /// [`MAX_BATCH_BYTES`].
    pub max_batch_bytes: usize,
    /// The most a scan gathers before it calls the visitor, where an entry
    /// counts as 8 bytes plus its key and value; an entry larger than this
    /// is gathered on its own. The visitor is never called under the
    /// store's lock. Default 64 KiB. With 0, every page is one entry.
    pub scan_page_bytes: usize,
    /// The size the table in memory may reach before it is handed to the
    /// store behind it, where an entry counts as 8 bytes plus its key and
    /// value. The store holds at most two tables, each at most this and one
    /// batch more. Default 64 MiB.
    pub table_bytes: u64,
    /// The size of a segment of the journal. A whole number of units of
    /// 4096 bytes (of the device's alignment for direct writes, where that
    /// is larger), at least six, and large enough for the largest record
    /// with the segment's header and one mark: a smaller setting is refused
    /// at open. Default 128 MiB.
    pub journal_segment_bytes: u64,
    /// The most work, in bytes, a commit has the store behind the table do
    /// before it returns. Default 32 MiB.
    pub step_cap_bytes: u64,
    /// The secret the journal's records and marks are sealed under. A torn
    /// end of the journal is searched for records over bytes the
    /// application wrote, and the seal is what keeps a value from passing
    /// for a record, so the application's data must not be able to know it.
    /// It is fixed when the view is made: an open with another secret is
    /// refused. Default 0, which is no secret.
    pub journal_secret: u64,
    /// The partition the view belongs to. Fixed when the view is made.
    pub partition: PartitionId,
    /// The name of the projection that fills the view. Fixed when the view
    /// is made.
    pub projection: String,
    /// The application's version of the projection. An open with another
    /// one is refused; an empty one is not compared.
    pub app_version: String,
    /// The cluster the view belongs to, 0 outside a replica group. Fixed
    /// when the view is made.
    pub cluster: u64,
    /// Whether the projection reads the view only through the read its
    /// step is given, and through no reader taken before. The store records
    /// the declaration and does not compare it at open. Default false.
    pub reads_only_through_step: bool,
}

impl Default for DiskViewConfig {
    fn default() -> DiskViewConfig {
        DiskViewConfig {
            max_key_bytes: 4096,
            max_value_bytes: 16 << 20,
            max_batch_bytes: 64 << 20,
            scan_page_bytes: 64 << 10,
            table_bytes: 64 << 20,
            journal_segment_bytes: 128 << 20,
            step_cap_bytes: 32 << 20,
            journal_secret: 0,
            partition: 0,
            projection: String::new(),
            app_version: String::new(),
            cluster: 0,
            reads_only_through_step: false,
        }
    }
}

impl DiskViewConfig {
    /// Refuses settings no store can be opened with, whatever the device.
    pub(crate) fn check(&self) -> Result<(), StoreError> {
        if self.max_batch_bytes > MAX_BATCH_BYTES {
            return Err(StoreError::Invalid(format!(
                "max_batch_bytes of {} is over the limit of {MAX_BATCH_BYTES}",
                self.max_batch_bytes
            )));
        }
        if self.table_bytes == 0 {
            return Err(StoreError::Invalid(
                "table_bytes of 0 leaves no room for a commit".into(),
            ));
        }
        Ok(())
    }

    /// The bytes of journal behind the table in memory at which the table
    /// is handed on, however small it is: one and a half times its size.
    /// Commits are padded to whole units, so many small ones would
    /// otherwise grow the journal without bound.
    pub(crate) fn journal_bound(&self) -> u64 {
        self.table_bytes.saturating_add(self.table_bytes / 2)
    }
}
