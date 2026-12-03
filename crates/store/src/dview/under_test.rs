//! The store behind the table as the tests of the front see it.
//!
//! The tests of the front in this crate, `tests/dview_front.rs` and
//! `tests/dview_faults.rs`, are written over any type that is
//! [`BackUnderTest`]. Each file ends with a line that makes its tests over
//! one such type, [`MemBackDisk`](super::MemBackDisk), in the module
//! `mem_back`. A store behind on disk is tested by a test file of its own
//! that takes each file in as a module by its path and makes the tests over
//! that store by one such line, as the macro at the end of each file says,
//! and no test is changed.

use std::sync::Arc;

use zr_core::{Lsn, StoreError};
use zr_io::Dir;

use super::{DiskViewConfig, DiskViewStore};

/// A store behind the table that the tests of the front can drive: a view
/// is opened over it, its work is held back, and it is made to fail or to
/// find damage where a store behind on disk may.
///
/// A value stands for what the store behind holds durably. It outlives
/// every store opened over it, as a disk outlives a crash, and a clone is
/// the same store behind. Every switch below is a fault or a word the
/// front must meet from any store behind it; one that a store behind on
/// disk cannot meet by its own files, it meets through a wrapper of its
/// own over them, as the one kept in memory does by its switches.
pub trait BackUnderTest: Clone + Send + Sync + 'static {
    /// One that holds nothing, over which a table handed on becomes durable
    /// at the `steps`-th step after it, at the first if `steps` is 0.
    fn taking(steps: u32) -> Self;

    /// One that holds nothing, over which a table handed on becomes durable
    /// at the first step after it.
    fn fresh() -> Self {
        Self::taking(1)
    }

    /// Opens the view kept in `dir` over this store behind, as
    /// [`DiskViewStore::open`] does over the one kept in memory.
    fn open_store(
        &self,
        dir: Arc<dyn Dir>,
        config: DiskViewConfig,
    ) -> Result<DiskViewStore, StoreError>;

    /// From now on no step makes anything durable, and a store that must
    /// wait for the store behind waits, until [`BackUnderTest::release`].
    fn hold(&self);

    /// Ends [`BackUnderTest::hold`] and wakes whoever waits.
    fn release(&self);

    /// Whether a store is waiting for the store behind now.
    fn waiting(&self) -> bool;

    /// The position up to which the store behind holds the changes durably.
    fn position(&self) -> Lsn;

    /// From now on the entry of `key` reads as damaged, as a block gone bad
    /// on a disk does: a lookup of the key, a scan that reaches it, a check
    /// and the step that would make a table durable all report damage,
    /// across a crash and an open too.
    fn spoil(&self, key: &[u8]);

    /// From now on opening a store over this one finds damage.
    fn spoil_open(&self);

    /// The next step that would make a table durable fails, as a sync does:
    /// the store sees an error and is told nothing more. With `kept` the
    /// table has reached the disk all the same, which only the next open
    /// finds; without it the table is lost.
    fn fail_next_step(&self, kept: bool);

    /// The next wait makes the table that is owed durable, as every wait
    /// does, and then reports no room on the disk, once: a store behind
    /// that held the table and then met a bound of its own. The contract
    /// allows it, since the store behind can be asked again.
    fn full_after_wait(&self);

    /// The next backup writes its first `bytes` bytes into the directory it
    /// is given and then fails, as a write that fails part of the way
    /// through does.
    fn fail_backup_after(&self, bytes: usize);

    /// The next backup says that it stands at a record of the journal far
    /// past the last one the journal holds: a store behind that breaks its
    /// word.
    fn misplace_next_backup(&self);

    /// The position a whole backup of this kind in `to` stands at, or
    /// `None` where `to` holds none: no backup, or what one that failed
    /// left.
    fn backup_in(to: &dyn Dir) -> Option<Lsn>;
}
