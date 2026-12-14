//! The table: one slot for each partition and one for each node, and the
//! merge that keeps the higher entry.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use super::{Entry, MAX_PARTITIONS, NodeEntry, NodeId, PlacementError};

/// Where a slot's entry came from. At equal bytes the higher source is kept,
/// whatever arrived first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Source {
    /// The placement the fleet was formatted with.
    Formation,
    /// The hint file read at start.
    Hint,
    /// A peer's push or answer.
    Sent,
    /// The node's own replica: it holds the partition.
    Own,
}

/// What a merge or write did to its slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Merged {
    /// The entry outranked the slot's and took its place.
    Adopted,
    /// The slot kept what it held.
    Kept,
    /// The entry equals the slot's and came from a higher source: the slot's
    /// source rose, its entry and version did not change.
    Raised,
    /// The slot's entry is at the largest count, so no correction can pass
    /// it. Nothing changed.
    AtLimit,
}

/// One partition's slot: its entry, where the entry came from, and the
/// table's version when it was taken.
///
/// The version is a field of the slot, not a value beside it. The writer
/// gives the new entry its version before the swap and replaces the slot
/// whole, so a reader that takes a slot can never pair a new entry with an
/// old version, and an answer from before the change cannot pass a compare
/// against it.
///
/// A merge of the same entry from a higher source raises the slot's source
/// in place and leaves its version: it says [`Merged::Raised`], and a writer
/// that publishes slots publishes that one again.
#[derive(Clone, Debug)]
pub struct Slot {
    entry: Entry,
    source: Source,
    version: u64,
}

impl Slot {
    /// The best entry the table has seen for the partition.
    pub fn entry(&self) -> &Entry {
        &self.entry
    }

    /// Where it came from.
    pub fn source(&self) -> Source {
        self.source
    }

    /// The table's version when this slot last changed.
    pub fn version(&self) -> u64 {
        self.version
    }
}

/// One node's slot, versioned as a [`Slot`] is.
#[derive(Clone, Debug)]
pub struct NodeSlot {
    entry: NodeEntry,
    source: Source,
    version: u64,
}

impl NodeSlot {
    /// The best entry the table has seen for the node.
    pub fn entry(&self) -> &NodeEntry {
        &self.entry
    }

    /// Where it came from.
    pub fn source(&self) -> Source {
        self.source
    }

    /// The table's version when this slot last changed.
    pub fn version(&self) -> u64 {
        self.version
    }
}

/// What one node knows of where the fleet's partitions are.
///
/// Each partition's slot holds the highest [`Entry`] seen for it, and each
/// node's slot the highest [`NodeEntry`]. A merge is one compare and, if the
/// entry is higher, one store. The table's version rises by one with each
/// entry taken, and the slot carries the version at which it changed.
#[derive(Clone, Debug)]
pub struct Table {
    pub(super) partitions: u32,
    pub(super) slots: Vec<Option<Slot>>,
    pub(super) nodes: BTreeMap<NodeId, NodeSlot>,
    version: u64,
}

impl Table {
    /// An empty table for `partitions` partitions, 1 to [`MAX_PARTITIONS`].
    /// It takes one slot's room for each.
    pub fn new(partitions: u32) -> Result<Table, PlacementError> {
        if partitions == 0 || partitions > MAX_PARTITIONS {
            return Err(PlacementError::Invalid(
                "a count of partitions not 1 to 2^31",
            ));
        }
        let mut slots = Vec::new();
        slots.resize_with(partitions as usize, || None);
        Ok(Table {
            partitions,
            slots,
            nodes: BTreeMap::new(),
            version: 0,
        })
    }

    /// The count of partitions.
    pub fn partitions(&self) -> u32 {
        self.partitions
    }

    /// The table's version: how many entries it has taken.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Partition `p`'s slot, if anything has been taken for it.
    pub fn get(&self, p: u32) -> Option<&Slot> {
        self.slots.get(p as usize)?.as_ref()
    }

    /// Node `node`'s slot, if anything has been taken for it.
    pub fn node(&self, node: NodeId) -> Option<&NodeSlot> {
        self.nodes.get(&node)
    }

    /// The nodes' slots, by node number.
    pub fn nodes(&self) -> impl Iterator<Item = &NodeSlot> {
        self.nodes.values()
    }

    /// How many nodes have a slot.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Drops the slot of every node `keep` says no to, and returns how many
    /// it dropped. The table's version rises by one if it dropped any, so
    /// that what was saved of the table is known to be behind it.
    ///
    /// A table merges whatever node entry it is handed; its user decides
    /// which nodes belong to the fleet, and drops the others with this.
    pub fn retain_nodes(&mut self, mut keep: impl FnMut(NodeId) -> bool) -> usize {
        let before = self.nodes.len();
        self.nodes.retain(|&node, _| keep(node));
        let dropped = before - self.nodes.len();
        if dropped > 0 {
            self.version += 1;
        }
        dropped
    }

    /// Takes `entry` if it outranks the slot's. At equal bytes the slot keeps
    /// the higher of the two sources, and says [`Merged::Raised`] if that is
    /// the new one. Refused if the partition is outside the table.
    pub fn merge(&mut self, entry: Entry, source: Source) -> Result<Merged, PlacementError> {
        let p = self.index(&entry)?;
        Ok(self.put(p, entry, source))
    }

    /// Takes `entry` if it outranks the node's slot, as [`Table::merge`].
    pub fn merge_node(&mut self, entry: NodeEntry, source: Source) -> Merged {
        match self.nodes.get_mut(&entry.node()) {
            Some(slot) => match entry.cmp(&slot.entry) {
                Ordering::Greater => {
                    self.version += 1;
                    *slot = NodeSlot {
                        entry,
                        source,
                        version: self.version,
                    };
                    Merged::Adopted
                }
                Ordering::Equal if source > slot.source => {
                    slot.source = source;
                    Merged::Raised
                }
                Ordering::Equal | Ordering::Less => Merged::Kept,
            },
            None => {
                self.version += 1;
                let slot = NodeSlot {
                    entry: entry.clone(),
                    source,
                    version: self.version,
                };
                self.nodes.insert(entry.node(), slot);
                Merged::Adopted
            }
        }
    }

    /// A holder writes its own entry for a partition it holds.
    ///
    /// If its (epoch, view) is not below the slot's, it takes the slot's
    /// count when that is higher, so that a count raised against a wrong entry
    /// carries on into the holder's newer ones. It writes only if the result
    /// outranks the slot. Refused if the partition is outside the table.
    pub fn write_own(&mut self, own: Entry) -> Result<Merged, PlacementError> {
        let p = self.index(&own)?;
        let candidate = match &self.slots[p] {
            Some(slot) => {
                let s = &slot.entry;
                if (own.epoch(), own.view()) >= (s.epoch(), s.view()) && s.count() > own.count() {
                    own.with_count(s.count())
                } else {
                    own
                }
            }
            None => own,
        };
        Ok(self.put(p, candidate, Source::Own))
    }

    /// A primary corrects a slot that [disagrees](Entry::disagrees) with its
    /// own entry once its check has found no higher epoch or view.
    ///
    /// The count is set against what the slot holds now, at the merge, as the
    /// slot's count plus one, so the correction outranks it. At the largest
    /// count nothing can pass the slot, and nothing changes. A slot that does
    /// not disagree takes the ordinary [`Table::write_own`].
    pub fn correct(&mut self, own: Entry) -> Result<Merged, PlacementError> {
        let p = self.index(&own)?;
        match &self.slots[p] {
            Some(slot) if slot.entry.disagrees(&own) => match slot.entry.count().checked_add(1) {
                Some(count) => Ok(self.put(p, own.with_count(count), Source::Own)),
                None => Ok(Merged::AtLimit),
            },
            _ => self.write_own(own),
        }
    }

    /// Whether the slot of `own`'s partition [disagrees](Entry::disagrees)
    /// with it: what arms a primary's check. An empty slot does not.
    pub fn disagrees(&self, own: &Entry) -> bool {
        self.get(own.partition())
            .is_some_and(|slot| slot.entry.disagrees(own))
    }

    fn index(&self, entry: &Entry) -> Result<usize, PlacementError> {
        if entry.partition() < self.partitions {
            Ok(entry.partition() as usize)
        } else {
            Err(PlacementError::Invalid("a partition outside the table"))
        }
    }

    fn put(&mut self, p: usize, entry: Entry, source: Source) -> Merged {
        match &mut self.slots[p] {
            Some(slot) => match entry.cmp(&slot.entry) {
                Ordering::Greater => {
                    self.version += 1;
                    *slot = Slot {
                        entry,
                        source,
                        version: self.version,
                    };
                    Merged::Adopted
                }
                Ordering::Equal if source > slot.source => {
                    slot.source = source;
                    Merged::Raised
                }
                Ordering::Equal | Ordering::Less => Merged::Kept,
            },
            empty => {
                self.version += 1;
                *empty = Some(Slot {
                    entry,
                    source,
                    version: self.version,
                });
                Merged::Adopted
            }
        }
    }
}
