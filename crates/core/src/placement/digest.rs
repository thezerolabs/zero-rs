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
    (4 + 8 * (ranges(partitions) + BUCKETS)).max(MIN_DIGEST)
}

/// The longest answer to a digest for `partitions` partitions:
/// [`ANSWER_FACTOR`] times [`digest_len`].
pub fn answer_limit(partitions: u32) -> usize {
    ANSWER_FACTOR * digest_len(partitions)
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
        if partitions == 0 || partitions > MAX_PARTITIONS {
            return Err(PlacementError::Invalid(
                "a count of partitions not 1 to 2^31",
            ));
        }
        if bytes.len() != digest_len(partitions) {
            return Err(PlacementError::Malformed("a digest of another length"));
        }
        let mut r = Reader::new(bytes);
        let resume = r.u32()?;
        if !valid_point(resume, partitions) {
            return Err(PlacementError::Malformed(
                "a resume point outside the table",
            ));
        }
        let mut ranges_ = Vec::with_capacity(ranges(partitions));
        for _ in 0..ranges(partitions) {
            ranges_.push(r.u64()?);
        }
        let mut buckets = [0; BUCKETS];
        for b in &mut buckets {
            *b = r.u64()?;
        }
        Ok(Digest {
            partitions,
            resume,
            ranges: ranges_,
            buckets,
        })
    }

    /// The digest's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(digest_len(self.partitions));
        out.extend_from_slice(&self.resume.to_le_bytes());
        for h in self.ranges.iter().chain(&self.buckets) {
            out.extend_from_slice(&h.to_le_bytes());
        }
        out.resize(digest_len(self.partitions), 0);
        out
    }

    /// Where the answer starts.
    pub fn resume(&self) -> u32 {
        self.resume
    }

    /// The count of partitions the digest was made for.
    pub fn partitions(&self) -> u32 {
        self.partitions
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
        let mut r = Reader::new(bytes);
        let start = r.u32()?;
        let cut = match r.u32()? {
            u32::MAX => None,
            c => Some(c),
        };
        let n = r.count(1)?;
        let mut spans = Vec::with_capacity(n);
        for _ in 0..n {
            let u = r.var()?;
            spans
                .push(u32::try_from(u).map_err(|_| PlacementError::Malformed("a unit past 2^32"))?);
        }
        let n = r.count(2)?;
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            let len = r.var()?;
            let len = usize::try_from(len).map_err(|_| PlacementError::Malformed("ends early"))?;
            entries.push(Entry::decode(r.take(len)?)?);
        }
        let n = r.count(2)?;
        let mut nodes = Vec::with_capacity(n);
        for _ in 0..n {
            let len = r.var()?;
            let len = usize::try_from(len).map_err(|_| PlacementError::Malformed("ends early"))?;
            nodes.push(NodeEntry::decode(r.take(len)?)?);
        }
        if r.left() > 0 {
            return Err(PlacementError::Malformed("bytes past the answer"));
        }
        Ok(Entries {
            start,
            cut,
            spans,
            entries,
            nodes,
        })
    }

    /// The answer's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.start.to_le_bytes());
        out.extend_from_slice(&self.cut.unwrap_or(u32::MAX).to_le_bytes());
        put_var(&mut out, self.spans.len() as u64);
        for &u in &self.spans {
            put_var(&mut out, u64::from(u));
        }
        put_var(&mut out, self.entries.len() as u64);
        for e in &self.entries {
            put_var(&mut out, e.bytes().len() as u64);
            out.extend_from_slice(e.bytes());
        }
        put_var(&mut out, self.nodes.len() as u64);
        for e in &self.nodes {
            put_var(&mut out, e.bytes().len() as u64);
            out.extend_from_slice(e.bytes());
        }
        out
    }

    /// The point the answer started at: the digest's resume point.
    pub fn start(&self) -> u32 {
        self.start
    }

    /// The point of the first entry not sent, if the answer was cut. The
    /// asker's next digest resumes there.
    pub fn cut(&self) -> Option<u32> {
        self.cut
    }

    /// The units whose hashes differed, that the answer covers.
    pub fn spans(&self) -> &[u32] {
        &self.spans
    }

    /// The entries.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The node entries.
    pub fn nodes(&self) -> &[NodeEntry] {
        &self.nodes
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
        let resume = if valid_point(resume, self.partitions) {
            resume
        } else {
            0
        };
        let (ranges, buckets) = self.hashes();
        Digest {
            partitions: self.partitions,
            resume,
            ranges,
            buckets,
        }
    }

    /// The answer to a peer's digest: what this table holds in each unit
    /// whose hash differs, walking the units in order from the digest's
    /// resume point round to it again, and cut at the first entry that would
    /// take the answer past [`answer_limit`]. A digest for another count of
    /// partitions is answered with nothing.
    pub fn answer(&self, digest: &Digest) -> Entries {
        let start = digest.resume;
        let mut out = Entries {
            start,
            cut: None,
            spans: Vec::new(),
            entries: Vec::new(),
            nodes: Vec::new(),
        };
        if digest.partitions != self.partitions {
            return out;
        }
        let limit = answer_limit(self.partitions);
        let (ranges, buckets) = self.hashes();
        let r = ranges.len();
        let mut size = HEADER;
        for seg in self.walk(start) {
            let (mine, theirs) = if seg.unit < r {
                (ranges[seg.unit], digest.ranges[seg.unit])
            } else {
                (buckets[seg.unit - r], digest.buckets[seg.unit - r])
            };
            if mine == theirs {
                continue;
            }
            let unit = seg.unit as u32;
            // The walk's last segment is its first unit again.
            if out.spans.first() != Some(&unit) {
                let cost = var_len(u64::from(unit));
                if size + cost > limit {
                    out.cut = Some(seg.lo as u32);
                    return out;
                }
                size += cost;
                out.spans.push(unit);
            }
            for (point, item) in self.items(&seg) {
                let cost = item.len();
                if size + cost > limit {
                    out.cut = Some(point);
                    return out;
                }
                size += cost;
                match item {
                    Item::Entry(e) => out.entries.push(e.clone()),
                    Item::Node(e) => out.nodes.push(e.clone()),
                }
            }
        }
        out
    }

    /// Takes every entry and node entry of an answer, from `source`, and
    /// returns how many it adopted. Entries for partitions outside the table
    /// are passed over.
    ///
    /// It says only how many. A writer that publishes each slot that changes
    /// merges the answer's [`Entries::entries`] and [`Entries::nodes`] one by
    /// one with [`Table::merge`] and [`Table::merge_node`], and publishes the
    /// slots they say were [adopted](Merged::Adopted) or
    /// [raised](Merged::Raised): no scan of the table is needed.
    pub fn take(&mut self, entries: &Entries, source: Source) -> usize {
        let mut adopted = 0;
        for e in &entries.entries {
            if matches!(self.merge(e.clone(), source), Ok(Merged::Adopted)) {
                adopted += 1;
            }
        }
        for e in &entries.nodes {
            if self.merge_node(e.clone(), source) == Merged::Adopted {
                adopted += 1;
            }
        }
        adopted
    }

    /// What the asker sends back after an answer: its own entries, in the
    /// answer's units and between its start and its cut, that the answerer
    /// lacks or holds lower. It is cut at [`answer_limit`] as an answer is,
    /// and names no units.
    pub fn back(&self, answer: &Entries) -> Entries {
        let mut out = Entries {
            start: answer.start,
            cut: answer.cut,
            spans: Vec::new(),
            entries: Vec::new(),
            nodes: Vec::new(),
        };
        if !valid_point(answer.start, self.partitions)
            || answer.cut.is_some_and(|c| !valid_point(c, self.partitions))
        {
            return out;
        }
        let mut theirs: BTreeMap<u32, &Entry> = BTreeMap::new();
        for e in &answer.entries {
            let held = theirs.entry(e.partition()).or_insert(e);
            if e > *held {
                *held = e;
            }
        }
        let mut their_nodes: BTreeMap<NodeId, &NodeEntry> = BTreeMap::new();
        for e in &answer.nodes {
            let held = their_nodes.entry(e.node()).or_insert(e);
            if e > *held {
                *held = e;
            }
        }
        let limit = answer_limit(self.partitions);
        let mut size = HEADER;
        let mut listed = vec![false; ranges(self.partitions) + BUCKETS];
        for &u in &answer.spans {
            if let Some(l) = listed.get_mut(u as usize) {
                *l = true;
            }
        }
        for seg in self.walk(answer.start) {
            // The cut lies in one segment; nothing at or past it is covered.
            let hi = match answer.cut.map(u64::from) {
                Some(c)
                    if unit_of(c as u32, self.partitions) == Some(seg.unit)
                        && seg.lo <= c
                        && c < seg.hi =>
                {
                    c
                }
                _ => seg.hi,
            };
            if listed[seg.unit] {
                let part = Segment {
                    unit: seg.unit,
                    lo: seg.lo,
                    hi,
                };
                for (point, item) in self.items(&part) {
                    let lower = match item {
                        Item::Entry(e) => theirs.get(&e.partition()).is_none_or(|t| *t < e),
                        Item::Node(e) => their_nodes.get(&e.node()).is_none_or(|t| *t < e),
                    };
                    if !lower {
                        continue;
                    }
                    let cost = item.len();
                    if size + cost > limit {
                        out.cut = Some(point);
                        return out;
                    }
                    size += cost;
                    match item {
                        Item::Entry(e) => out.entries.push(e.clone()),
                        Item::Node(e) => out.nodes.push(e.clone()),
                    }
                }
            }
            if hi < seg.hi {
                break;
            }
        }
        out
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
