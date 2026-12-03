//! The table in memory: the changes of the commits the store behind the
//! journal does not hold yet, by key.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zr_core::ViewBatch;

/// What a commit did to a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    /// The key was given this value.
    Put(Vec<u8>),
    /// The key was removed. The mark hides what older tables and the store
    /// behind them hold for the key.
    Delete,
}

impl Change {
    /// The value the key was given; `None` for a delete mark.
    pub(crate) fn value(&self) -> Option<&[u8]> {
        match self {
            Change::Put(value) => Some(&value[..]),
            Change::Delete => None,
        }
    }

    /// The value the key was given, taken out; `None` for a delete mark.
    pub(crate) fn into_value(self) -> Option<Vec<u8>> {
        match self {
            Change::Put(value) => Some(value),
            Change::Delete => None,
        }
    }
}

/// The size an entry counts for: 8 bytes, its key and its value. A delete
/// mark counts as an entry with no value.
pub(crate) fn entry_size(key: usize, value: usize) -> u64 {
    8 + key as u64 + value as u64
}

/// The most `batch` can add to a table: the size of every entry it names.
pub(crate) fn growth(batch: &ViewBatch) -> u64 {
    let puts = batch
        .puts
        .iter()
        .map(|(key, value)| entry_size(key.len(), value.len()));
    let deletes = batch.deletes.iter().map(|key| entry_size(key.len(), 0));
    puts.chain(deletes).fold(0, u64::saturating_add)
}

/// The bytes the store's tables hold, kept where any thread can read them.
///
/// The table that takes commits is counted by the store. A table handed to
/// the store behind is counted from the moment it is frozen until the last
/// holder lets go of it, a reader in the middle of a scan included: the
/// count goes down when the table itself is freed.
#[derive(Debug, Default)]
pub(crate) struct Account {
    active: AtomicU64,
    frozen: AtomicU64,
}

impl Account {
    /// The bytes of the table that takes commits.
    pub(crate) fn active(&self) -> u64 {
        self.active.load(Ordering::Relaxed)
    }

    /// The bytes of the frozen tables not yet freed.
    pub(crate) fn frozen(&self) -> u64 {
        self.frozen.load(Ordering::Relaxed)
    }

    /// Records the size of the table that takes commits.
    pub(crate) fn set_active(&self, bytes: u64) {
        self.active.store(bytes, Ordering::Relaxed);
    }
}

/// A sorted map of keys to what the newest commit did to each.
#[derive(Debug, Default)]
pub(crate) struct Table {
    entries: BTreeMap<Vec<u8>, Change>,
    /// The sum of [`entry_size`] over the entries.
    bytes: u64,
    /// The account a frozen table is counted in until it is freed.
    counted: Option<Arc<Account>>,
}

impl Table {
    /// The sum of [`entry_size`] over the entries.
    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Gives `key` the value `value`.
    pub(crate) fn put(&mut self, key: &[u8], value: &[u8]) {
        self.set(key, Change::Put(value.to_vec()));
    }

    /// Marks `key` as removed.
    pub(crate) fn delete(&mut self, key: &[u8]) {
        self.set(key, Change::Delete);
    }

    fn set(&mut self, key: &[u8], change: Change) {
        let size = |change: &Change| entry_size(key.len(), change.value().map_or(0, <[u8]>::len));
        self.bytes += size(&change);
        match self.entries.get_mut(key) {
            Some(old) => {
                self.bytes -= size(old);
                *old = change;
            }
            None => {
                self.entries.insert(key.to_vec(), change);
            }
        }
    }

    /// Applies a batch as a commit does: its puts in order, then its
    /// deletes.
    pub(crate) fn apply(&mut self, batch: &ViewBatch) {
        for (key, value) in &batch.puts {
            self.put(key, value);
        }
        for key in &batch.deletes {
            self.delete(key);
        }
    }

    /// What the table says of `key`, if it says anything.
    pub(crate) fn get(&self, key: &[u8]) -> Option<&Change> {
        self.entries.get(key)
    }

    /// The entries from `from` on, in key order.
    pub(crate) fn range<'a>(
        &'a self,
        from: Bound<&[u8]>,
    ) -> impl Iterator<Item = (&'a [u8], &'a Change)> + use<'a> {
        self.entries
            .range::<[u8], _>((from, Bound::Unbounded))
            .map(|(key, change)| (&key[..], change))
    }

    /// The table as one that takes no more changes, counted in `account`
    /// until it is freed.
    pub(crate) fn freeze(mut self, account: &Arc<Account>) -> Arc<Table> {
        account.frozen.fetch_add(self.bytes, Ordering::Relaxed);
        self.counted = Some(Arc::clone(account));
        Arc::new(self)
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        if let Some(account) = &self.counted {
            account.frozen.fetch_sub(self.bytes, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_counts_what_it_holds_and_a_delete_mark_replaces_a_value() {
        let mut table = Table::default();
        table.put(b"a", b"12345");
        table.put(b"b", b"1");
        assert_eq!(table.bytes(), 14 + 10);
        table.put(b"a", b"1");
        assert_eq!(table.bytes(), 10 + 10);
        table.delete(b"b");
        assert_eq!(table.bytes(), 10 + 9);
        assert_eq!(table.get(b"a"), Some(&Change::Put(b"1".to_vec())));
        assert_eq!(table.get(b"b"), Some(&Change::Delete));
        assert_eq!(table.get(b"c"), None);
        let keys: Vec<&[u8]> = table
            .range(Bound::Excluded(b"a"))
            .map(|(key, _)| key)
            .collect();
        assert_eq!(keys, vec![&b"b"[..]]);
    }

    #[test]
    fn a_frozen_table_is_counted_until_its_last_holder_lets_go() {
        let account = Arc::new(Account::default());
        let mut table = Table::default();
        table.put(b"key", b"value");
        let frozen = table.freeze(&account);
        let held = Arc::clone(&frozen);
        assert_eq!(account.frozen(), 16);
        drop(frozen);
        assert_eq!(account.frozen(), 16);
        drop(held);
        assert_eq!(account.frozen(), 0);
    }
}
