//! A published version: the store's tables at one position, which never
//! change.

use std::sync::Arc;

use zr_core::{KeyRange, Lsn, NotLoaded, StateVersion, StoreError, TableId};

use crate::ledger::Figures;
use crate::tree::Tree;

/// The store's tables at one position.
///
/// Taking one is a reference count for each table; it holds the trees'
/// nodes as they were, while the standby goes on writing copies of those it
/// changes. The store counts what each version keeps from the reference
/// counts of the versions themselves, so a version is only ever shared by
/// its `Arc`.
pub struct Version {
    pub(crate) at: Lsn,
    pub(crate) ids: Arc<[TableId]>,
    pub(crate) trees: Box<[Tree]>,
    /// The store's count of its versions: the stamp its nodes are written
    /// for, one more at each publish, from one.
    pub(crate) stamp: u64,
    pub(crate) figures: Arc<Figures>,
}

/// Counted for the tests, which bound where a version is let go.
#[cfg(test)]
impl Drop for Version {
    fn drop(&mut self) {
        crate::mem::tally::dropped();
    }
}

impl Version {
    pub(crate) fn tree(&self, table: TableId) -> Option<&Tree> {
        let at = self.ids.binary_search(&table).ok()?;
        Some(&self.trees[at])
    }

    /// The position it holds everything up to.
    pub fn position(&self) -> Lsn {
        self.at
    }

    /// The record under `key`, if there is one.
    pub fn get(&self, table: TableId, key: &[u8]) -> Option<&[u8]> {
        self.tree(table)?.get(key)
    }

    /// Visits the entries of `range` in its order, at most `limit` of them.
    /// Returns true when the range was read to its end.
    pub fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> bool {
        match self.tree(table) {
            Some(tree) => tree.range(range, limit, visit),
            None => true,
        }
    }

    /// How many entries a table holds.
    pub fn len(&self, table: TableId) -> usize {
        self.tree(table).map_or(0, Tree::len)
    }

    /// The bytes of the keys and values of every table.
    pub fn bytes(&self) -> usize {
        self.trees.iter().map(Tree::bytes).sum()
    }

    /// What holding the version at position `older` costs beyond holding
    /// this one: the bytes of the nodes and long values that the versions
    /// from it up to this one, this one left out, keep alive and that
    /// neither this version nor a newer one holds. Zero when no version at
    /// or after `older` is older than this one, or none is alive.
    ///
    /// Exact as of the store's last publish, byte for byte as the store
    /// counts a node (the node, its bytes and its counts) and a long value
    /// (its length and its counts): a version counts as alive while anyone
    /// holds it, the readers' slot of the newest included, which lets the
    /// one before go at the store's next step when a reader held the slot
    /// at the publish. It moves only at a publish, as the store writes on
    /// and as versions are let go.
    pub fn kept(&self, older: Lsn) -> u64 {
        self.figures.kept(self.stamp, older)
    }
}

impl StateVersion for Version {
    fn position(&self) -> Lsn {
        self.at
    }

    fn kept(&self, older: Lsn) -> u64 {
        Version::kept(self, older)
    }

    fn get_in_memory(&self, table: TableId, key: &[u8]) -> Result<Option<&[u8]>, NotLoaded> {
        Ok(Version::get(self, table, key))
    }

    fn get(&self, table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, StoreError> {
        match Version::get(self, table, key) {
            Some(value) => {
                out.extend_from_slice(value);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StoreError> {
        Ok(Version::range(self, table, range, limit, visit))
    }
}
