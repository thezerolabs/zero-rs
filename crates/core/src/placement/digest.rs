//! The digest that finds where two tables differ, and the answer that
//! repairs them.

use std::collections::BTreeMap;

use super::{
    Entry, Fnv, MAX_PARTITIONS, Merged, NodeEntry, NodeId, PlacementError, Reader, Source, Table,
    is_node, var_len,
};
use crate::record::put_var;

/// Partitions hashed together in one range of a digest: 64.
pub const RANGE: u32 = 64;
/// Buckets of node entries in a digest, by node number modulo 16: 16.
pub const BUCKETS: usize = 16;
/// The shortest digest, in bytes: 512.
pub const MIN_DIGEST: usize = 512;
/// An answer is at most this many times its digest's length: 16.
pub const ANSWER_FACTOR: usize = 16;

/// The one legal length of a digest for `partitions` partitions: 4 bytes of
/// resume point, 8 for each range of [`RANGE`] partitions and for each of
/// [`BUCKETS`] buckets, and zeros up to at least [`MIN_DIGEST`].
pub fn digest_len(partitions: u32) -> usize {
    todo!()
}

/// The longest answer to a digest for `partitions` partitions:
/// [`ANSWER_FACTOR`] times [`digest_len`].
pub fn answer_limit(partitions: u32) -> usize {
    todo!()
}

/// The count of ranges.
fn ranges(partitions: u32) -> usize {
    partitions.div_ceil(RANGE) as usize
}

/// The point of a node: past every partition.
fn node_point(node: NodeId) -> u32 {
    MAX_PARTITIONS + u32::from(node)
}

/// Whether `point` names a place in a table of `partitions`: a partition, or
/// a node.
fn valid_point(point: u32, partitions: u32) -> bool {
    point < partitions
        || (point >= MAX_PARTITIONS && u16::try_from(point - MAX_PARTITIONS).is_ok_and(is_node))
}

/// What a table holds, in a few hashes: one for each range of [`RANGE`]
/// partitions and one for each of [`BUCKETS`] buckets of node entries, with
/// the point the asker's last answer was cut at.
///
/// A range's hash is FNV-1a over, for each partition of the range that holds
/// an entry, in order, its number (4 bytes) and its entry's hash (8 bytes),
/// little-endian. A bucket's is the same over each node of the bucket that
/// holds an entry: its number (2 bytes) and its entry's hash.
///
/// The resume point is a partition, or [`MAX_PARTITIONS`] plus a node. It is
/// 32 bits so that it can name any entry, and an answer cut inside one range
/// resumes where it was cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Digest {
    partitions: u32,
    resume: u32,
    ranges: Vec<u64>,
    buckets: [u64; BUCKETS],
}

impl Digest {
    /// The digest these bytes encode, for a table of `partitions`. Refused:
    /// any length but [`digest_len`]`(partitions)`, or a resume point that
    /// names no partition or node. The padding is not read.
    pub fn decode(bytes: &[u8], partitions: u32) -> Result<Digest, PlacementError> {
        todo!()
    }

    /// The digest's bytes.
    pub fn encode(&self) -> Vec<u8> {
        todo!()
    }

    /// Where the answer starts.
    pub fn resume(&self) -> u32 {
        todo!()
    }

    /// The count of partitions the digest was made for.
    pub fn partitions(&self) -> u32 {
        todo!()
    }
}

/// An answer to a digest, or what the asker sends back.
///
/// It names the point it started at, the point it was cut at if it was, the
/// units (ranges, then buckets after them) whose hashes differed, and every
/// entry and node entry the sender holds in those units between the two
/// points.
///
/// # Its bytes
///
/// The start and the cut, 4 bytes each, little-endian (`u32::MAX` for no
/// cut); the count of units, then each; the count of entries, then each as
/// its length and its bytes; the same for node entries. Counts, units and
/// lengths are variable-length integers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entries {
    start: u32,
    cut: Option<u32>,
    spans: Vec<u32>,
    entries: Vec<Entry>,
    nodes: Vec<NodeEntry>,
}

impl Entries {
    /// The answer these bytes encode.
    pub fn decode(bytes: &[u8]) -> Result<Entries, PlacementError> {
        todo!()
    }

    /// The answer's bytes.
    pub fn encode(&self) -> Vec<u8> {
        todo!()
    }

    /// The point the answer started at: the digest's resume point.
    pub fn start(&self) -> u32 {
        todo!()
    }

    /// The point of the first entry not sent, if the answer was cut. The
    /// asker's next digest resumes there.
    pub fn cut(&self) -> Option<u32> {
        todo!()
    }

    /// The units whose hashes differed, that the answer covers.
    pub fn spans(&self) -> &[u32] {
        todo!()
    }

    /// The entries.
    pub fn entries(&self) -> &[Entry] {
        todo!()
    }

    /// The node entries.
    pub fn nodes(&self) -> &[NodeEntry] {
        todo!()
    }
}

/// The bytes an answer may need around its units and entries: the start, the
/// cut and three counts at their longest.
const HEADER: usize = 4 + 4 + 3 * 5;

/// One item of a table, with its point.
enum Item<'a> {
    Entry(&'a Entry),
    Node(&'a NodeEntry),
}

impl Item<'_> {
    fn len(&self) -> usize {
        let n = match self {
            Item::Entry(e) => e.bytes().len(),
            Item::Node(e) => e.bytes().len(),
        };
        var_len(n as u64) + n
    }
}

/// One stretch of the walk: a unit and the points `lo..hi` of it.
struct Segment {
    unit: usize,
    lo: u64,
    hi: u64,
}

impl Table {
    /// The table's digest, resuming at `resume`. A point that names nothing
    /// in this table resumes at 0.
    pub fn digest(&self, resume: u32) -> Digest {
        todo!()
    }

    /// The answer to a peer's digest: what this table holds in each unit
    /// whose hash differs, walking the units in order from the digest's
    /// resume point round to it again, and cut at the first entry that would
    /// take the answer past [`answer_limit`]. A digest for another count of
    /// partitions is answered with nothing.
    pub fn answer(&self, digest: &Digest) -> Entries {
        todo!()
    }

    /// Takes every entry and node entry of an answer, from `source`, and
    /// returns how many it adopted. Entries for partitions outside the table
    /// are passed over.
    pub fn take(&mut self, entries: &Entries, source: Source) -> usize {
        todo!()
    }

    /// What the asker sends back after an answer: its own entries, in the
    /// answer's units and between its start and its cut, that the answerer
    /// lacks or holds lower. It is cut at [`answer_limit`] as an answer is,
    /// and names no units.
    pub fn back(&self, answer: &Entries) -> Entries {
        todo!()
    }

    /// The hash of each range and each bucket.
    fn hashes(&self) -> (Vec<u64>, [u64; BUCKETS]) {
        let ranges = self
            .slots
            .chunks(RANGE as usize)
            .enumerate()
            .map(|(i, chunk)| {
                let mut h = Fnv::new();
                for (j, slot) in chunk.iter().enumerate() {
                    if let Some(slot) = slot {
                        let p = i as u32 * RANGE + j as u32;
                        h.write(&p.to_le_bytes());
                        h.write(&slot.entry().hash().to_le_bytes());
                    }
                }
                h.finish()
            })
            .collect();
        let mut buckets = [Fnv::new(); BUCKETS];
        for (&node, slot) in &self.nodes {
            let h = &mut buckets[usize::from(node) % BUCKETS];
            h.write(&node.to_le_bytes());
            h.write(&slot.entry().hash().to_le_bytes());
        }
        (ranges, buckets.map(Fnv::finish))
    }

    /// The walk from `start`: its unit from `start` on, every other unit in
    /// order round to it, then its unit up to `start` if `start` is not its
    /// first point.
    fn walk(&self, start: u32) -> Vec<Segment> {
        let r = ranges(self.partitions);
        let units = r + BUCKETS;
        let first = unit_of(start, self.partitions).unwrap_or(0);
        let begin = |u: usize| -> u64 {
            if u < r {
                u as u64 * u64::from(RANGE)
            } else {
                u64::from(MAX_PARTITIONS) + (u - r) as u64
            }
        };
        let mut out = Vec::with_capacity(units + 1);
        out.push(Segment {
            unit: first,
            lo: u64::from(start),
            hi: u64::MAX,
        });
        for step in 1..units {
            let u = (first + step) % units;
            out.push(Segment {
                unit: u,
                lo: begin(u),
                hi: u64::MAX,
            });
        }
        if u64::from(start) > begin(first) {
            out.push(Segment {
                unit: first,
                lo: begin(first),
                hi: u64::from(start),
            });
        }
        out
    }

    /// This table's items in a segment, with their points, in order.
    fn items(&self, seg: &Segment) -> Vec<(u32, Item<'_>)> {
        let r = ranges(self.partitions);
        let mut out = Vec::new();
        if seg.unit < r {
            let first = seg.unit as u64 * u64::from(RANGE);
            let end = (first + u64::from(RANGE)).min(u64::from(self.partitions));
            for p in seg.lo.max(first)..seg.hi.min(end) {
                if let Some(slot) = &self.slots[p as usize] {
                    out.push((p as u32, Item::Entry(slot.entry())));
                }
            }
        } else {
            let bucket = seg.unit - r;
            for (&node, slot) in &self.nodes {
                let point = u64::from(node_point(node));
                if usize::from(node) % BUCKETS == bucket && seg.lo <= point && point < seg.hi {
                    out.push((node_point(node), Item::Node(slot.entry())));
                }
            }
        }
        out
    }
}

/// The unit a point lies in, if it names a partition or node of a table of
/// `partitions`.
fn unit_of(point: u32, partitions: u32) -> Option<usize> {
    if point < partitions {
        Some((point / RANGE) as usize)
    } else if valid_point(point, partitions) {
        Some(ranges(partitions) + (point - MAX_PARTITIONS) as usize % BUCKETS)
    } else {
        None
    }
}
