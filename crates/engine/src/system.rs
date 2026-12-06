//! The entries the system keeps beside a partition's state: what the system
//! records of its log carry ([`zr_core::record`]), by kind and key, each
//! with the time it ends.
//!
//! The engine knows nothing of what a kind means. It holds the entries,
//! drops those that have ended, and bounds how many of one kind are held:
//! whoever writes them reads them back, from the partition at start and
//! from each system record it applies.
//!
//! Time here is always the time stamped on a record, never a clock: an
//! entry has ended once a system record stamped at or after its end is
//! applied, so every copy of the partition holds the same entries at the
//! same position, and a snapshot holds the same bytes.

use std::collections::BTreeMap;

use zr_core::record::SystemBody;
use zr_core::{Lsn, Timestamp};

/// The most entries of one kind a partition holds in force. A system
/// record that would leave more of its kind in force, once those that have
/// ended at its time are dropped, is refused before it is written.
pub const SYSTEM_ENTRIES_MAX: usize = 16_384;

/// A system record a partition applied: where it is, its time, its kind and
/// its entries, each a key and the time it ends, zero for a key it removes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemApplied {
    /// The record's position.
    pub lsn: Lsn,
    /// The time stamped on the record.
    pub at: Timestamp,
    /// The kind of its entries.
    pub kind: u8,
    /// Its entries, in the order written.
    pub entries: Vec<(Vec<u8>, Timestamp)>,
}

impl SystemApplied {
    fn of(lsn: Lsn, at: Timestamp, body: &SystemBody<'_>) -> SystemApplied {
        SystemApplied {
            lsn,
            at,
            kind: body.kind(),
            entries: body.entries().map(|(k, e)| (k.to_vec(), e)).collect(),
        }
    }
}

/// The entries of one kind.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Kind {
    ends: BTreeMap<Box<[u8]>, Timestamp>,
    /// No later than the earliest end held, so that a record looks for
    /// entries that have ended only when one may have.
    earliest: Option<Timestamp>,
}

impl Kind {
    /// Drops the entries that have ended at `at`: those whose end is not
    /// later than it.
    fn drop_ended(&mut self, at: Timestamp) {
        if self.earliest.is_some_and(|e| e <= at) {
            self.ends.retain(|_, end| *end > at);
            self.earliest = self.ends.values().copied().min();
        }
    }

    /// Takes one entry: an end of zero removes the key, and any other keeps
    /// the later of the end held and this one.
    fn put(&mut self, key: &[u8], end: Timestamp, at: Timestamp) {
        if end == Timestamp(0) {
            self.ends.remove(key);
            return;
        }
        if end <= at {
            // It has ended already, and adds nothing.
            return;
        }
        let held = self.ends.entry(key.into()).or_insert(end);
        *held = (*held).max(end);
        self.earliest = Some(self.earliest.map_or(end, |e| e.min(end)));
    }
}

/// The entries a partition holds, by kind and key, each with the time it
/// ends.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemTable {
    kinds: BTreeMap<u8, Kind>,
}

impl SystemTable {
    /// Applies a system record stamped `at`: first drops what has ended at
    /// `at` in the record's kind, then takes its entries in order. Never
    /// fails: whether the record fits was judged before it was written
    /// ([`SystemTable::fits`]), and replay follows the log.
    pub(crate) fn apply(&mut self, at: Timestamp, body: &SystemBody<'_>) {
        let kind = self.kinds.entry(body.kind()).or_default();
        kind.drop_ended(at);
        for (key, end) in body.entries() {
            kind.put(key, end, at);
        }
        if kind.ends.is_empty() {
            self.kinds.remove(&body.kind());
        }
    }

    /// Whether a record stamped `at` of kind `kind` with `entries` leaves
    /// at most [`SYSTEM_ENTRIES_MAX`] entries of its kind in force, once
    /// those that have ended at `at` are dropped.
    pub(crate) fn fits(&self, at: Timestamp, kind: u8, entries: &[(&[u8], Timestamp)]) -> bool {
        let held = self.kinds.get(&kind);
        let live = |key: &[u8]| held.and_then(|k| k.ends.get(key)).is_some_and(|e| *e > at);
        let mut count = held.map_or(0, |k| k.ends.values().filter(|e| **e > at).count());
        // Whether each key this record touched is in force after the entry
        // that last touched it.
        let mut touched: Vec<(&[u8], bool)> = Vec::new();
        for (key, end) in entries {
            let before = touched
                .iter()
                .rev()
                .find(|(k, _)| k == key)
                .map_or_else(|| live(key), |(_, force)| *force);
            let after = *end != Timestamp(0) && (before || *end > at);
            match (before, after) {
                (false, true) => count += 1,
                (true, false) => count -= 1,
                _ => {}
            }
            touched.push((key, after));
        }
        count <= SYSTEM_ENTRIES_MAX
    }

    /// The end of `key` of kind `kind`, if it is held. An entry that has
    /// ended may still be held until the next system record of its kind.
    pub fn get(&self, kind: u8, key: &[u8]) -> Option<Timestamp> {
        self.kinds.get(&kind)?.ends.get(key).copied()
    }

    /// The entries held, by kind and then key, each with its end.
    pub fn entries(&self) -> impl Iterator<Item = (u8, &[u8], Timestamp)> + '_ {
        self.kinds
            .iter()
            .flat_map(|(kind, k)| k.ends.iter().map(move |(key, end)| (*kind, &key[..], *end)))
    }

    /// The entries in force at `at`: those whose end is later.
    pub fn in_force(&self, at: Timestamp) -> impl Iterator<Item = (u8, &[u8], Timestamp)> + '_ {
        self.entries().filter(move |(_, _, end)| *end > at)
    }

    /// The number of entries held, of every kind.
    pub fn len(&self) -> usize {
        self.kinds.values().map(|k| k.ends.len()).sum()
    }

    /// Whether no entry is held.
    pub fn is_empty(&self) -> bool {
        self.kinds.is_empty()
    }

    /// Puts back an entry read from a snapshot.
    pub(crate) fn restore(&mut self, kind: u8, key: &[u8], end: Timestamp) {
        let k = self.kinds.entry(kind).or_default();
        k.ends.insert(key.into(), end);
        k.earliest = Some(k.earliest.map_or(end, |e| e.min(end)));
    }

    /// What applying `body` at `lsn` and `at` gave, for whoever watches.
    pub(crate) fn applied(lsn: Lsn, at: Timestamp, body: &SystemBody<'_>) -> SystemApplied {
        SystemApplied::of(lsn, at, body)
    }
}
