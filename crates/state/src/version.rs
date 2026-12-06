//! A published version: the store's tables at one position, which never
//! change.

use std::sync::Arc;

use zr_core::{KeyRange, Lsn, NotLoaded, StateVersion, StoreError, TableId};

use crate::tree::Tree;

/// The store's tables at one position.
///
/// Taking one is a reference count for each table; it holds the trees'
/// nodes as they were, while the standby goes on writing copies of those it
/// changes.
#[derive(Clone)]
pub struct Version {
    pub(crate) at: Lsn,
    pub(crate) ids: Arc<[TableId]>,
    pub(crate) trees: Box<[Tree]>,
    /// The bytes the store had stopped sharing with older versions when it
    /// made this one, from its start.
    pub(crate) replaced: u64,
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

    /// The bytes the store had stopped sharing with older versions when it
    /// made this one, counted from its start: the nodes it copied to write
    /// them, and the nodes and long values it let go, that an older version
    /// still held. This version keeps alive at most the newest version's
    /// figure less its own beyond what the newest keeps.
    ///
    /// A bound, not a measure: the store keeps each version it publishes
    /// until the next, so the figure also counts the first write after each
    /// publish to every node, which only those versions kept. Under writes
    /// it grows with the nodes each step writes, while what an old version
    /// keeps stops growing once it shares nothing more with the newest.
    pub fn replaced(&self) -> u64 {
        self.replaced
    }
}

impl StateVersion for Version {
    fn position(&self) -> Lsn {
        self.at
    }

    fn replaced(&self) -> u64 {
        self.replaced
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
