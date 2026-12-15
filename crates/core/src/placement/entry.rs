//! A table entry, a node entry, and their order.

use std::cmp::Ordering;
use std::fmt;
use std::sync::Arc;

use super::{MAX_PARTITIONS, NodeId, PlacementError, Reader, fnv1a64, is_node, var_len};
use crate::record::put_var;

/// An address for the peer links: other nodes connect to it.
pub const USE_PEER: u8 = 1;
/// An address for clients.
pub const USE_CLIENT: u8 = 2;
/// An address for the administration listener.
pub const USE_ADMIN: u8 = 3;

/// The most members an entry names: 15.
pub const MAX_MEMBERS: usize = 15;
/// The most addresses one member carries: 3.
pub const MAX_ADDRESSES: usize = 3;
/// The longest address, in bytes: 128.
pub const MAX_ADDRESS: usize = 128;
/// The longest entry or node entry, in bytes: 7,168.
///
/// An entry is counted with its count at its longest (ten bytes), so that
/// raising its count never takes it past this. The smallest answer to a
/// digest is 8,192 bytes, so any legal entry fits in one.
pub const MAX_ENTRY: usize = 7_168;

/// The first byte of every entry and node entry this version writes.
const FORMAT: u8 = 1;

/// The offset of the count in an entry: after the format and the partition.
const COUNT_AT: usize = 5;

/// One address of a member, for one use.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Address {
    usage: u8,
    text: String,
}

impl Address {
    /// An address for `usage` (not 0; [`USE_PEER`], [`USE_CLIENT`] and
    /// [`USE_ADMIN`] are the uses this version knows), of 1 to
    /// [`MAX_ADDRESS`] bytes.
    pub fn new(usage: u8, text: &str) -> Result<Address, PlacementError> {
        if usage == 0 {
            return Err(PlacementError::Invalid("an address of use 0"));
        }
        if text.is_empty() || text.len() > MAX_ADDRESS {
            return Err(PlacementError::Invalid("an address not of 1 to 128 bytes"));
        }
        Ok(Address {
            usage,
            text: text.to_owned(),
        })
    }

    /// What the address is for.
    pub fn usage(&self) -> u8 {
        self.usage
    }

    /// The address.
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// One member of a partition: a node, the stint of its replica, and where it
/// is reached.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Member {
    node: NodeId,
    stint: u64,
    addresses: Vec<Address>,
}

impl Member {
    /// A member with 1 to [`MAX_ADDRESSES`] addresses of distinct uses.
    pub fn new(
        node: NodeId,
        stint: u64,
        addresses: Vec<Address>,
    ) -> Result<Member, PlacementError> {
        if !is_node(node) {
            return Err(PlacementError::Invalid("node 65,535"));
        }
        if addresses.is_empty() || addresses.len() > MAX_ADDRESSES {
            return Err(PlacementError::Invalid("a member without 1 to 3 addresses"));
        }
        for (i, a) in addresses.iter().enumerate() {
            if addresses[..i].iter().any(|b| b.usage == a.usage) {
                return Err(PlacementError::Invalid("two addresses of one use"));
            }
        }
        Ok(Member {
            node,
            stint,
            addresses,
        })
    }

    /// The node.
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// The stint of the node's replica: it changes each time the node joins
    /// the partition again.
    pub fn stint(&self) -> u64 {
        self.stint
    }

    /// The member's addresses.
    pub fn addresses(&self) -> &[Address] {
        &self.addresses
    }

    /// The member's address for `usage`, if it has one.
    pub fn address(&self, usage: u8) -> Option<&str> {
        self.addresses
            .iter()
            .find(|a| a.usage == usage)
            .map(Address::text)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.node.to_le_bytes());
        put_var(out, self.stint);
        out.push(self.addresses.len() as u8);
        for a in &self.addresses {
            out.push(a.usage);
            out.push(a.text.len() as u8);
            out.extend_from_slice(a.text.as_bytes());
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Member, PlacementError> {
        let node = r.u16()?;
        let stint = r.var()?;
        let n = usize::from(r.u8()?);
        if n == 0 || n > MAX_ADDRESSES {
            return Err(PlacementError::Malformed(
                "a member without 1 to 3 addresses",
            ));
        }
        let mut addresses = Vec::with_capacity(n);
        for _ in 0..n {
            let usage = r.u8()?;
            let len = usize::from(r.u8()?);
            let text = std::str::from_utf8(r.take(len)?)
                .map_err(|_| PlacementError::Malformed("an address that is not UTF-8"))?;
            addresses.push(Address::new(usage, text)?);
        }
        Member::new(node, stint, addresses)
    }
}

/// What a table holds for one partition: its members, its leader as last
/// heard of, and the count, epoch and view that rank it.
///
/// # Its bytes
///
/// The format byte 1; the partition (4 bytes, little-endian); the count, the
/// epoch, the view plus one (0 for none) and the leader plus one (0 for none),
/// each a variable-length integer; the number of members (1 to 15); for each,
/// its node (2 bytes), its stint, the number of its addresses (1 to 3), and
/// for each address its use, its length and its UTF-8 bytes. Then fields of
/// later versions, each a variable-length id, a variable-length length and
/// that many bytes: this version carries them, hashes them and never compares
/// them.
///
/// # Its order
///
/// Entries are ranked by count, then epoch, then view (none below every
/// view), then [`fnv1a64`] of the bytes, then the bytes. Two entries are equal
/// only if their bytes are. The order is total, so the merge that keeps the
/// higher is commutative, associative and idempotent, and every node that has
/// seen the same entries holds the same one.
#[derive(Clone)]
pub struct Entry(Arc<Inner>);

struct Inner {
    bytes: Vec<u8>,
    hash: u64,
    partition: u32,
    count: u64,
    epoch: u64,
    view: Option<u64>,
    leader: Option<NodeId>,
    members: Vec<Member>,
    after_count: usize,
}

impl Entry {
    /// An entry with no fields of later versions.
    ///
    /// Refused: no members or more than [`MAX_MEMBERS`]; two members of one
    /// node; a leader that is not a member; a view without a leader; the view
    /// `u64::MAX`; a partition of [`MAX_PARTITIONS`] or more; more than
    /// [`MAX_ENTRY`] bytes.
    pub fn new(
        partition: u32,
        count: u64,
        epoch: u64,
        view: Option<u64>,
        leader: Option<NodeId>,
        members: Vec<Member>,
    ) -> Result<Entry, PlacementError> {
        check(partition, view, leader, &members)?;
        let mut bytes = Vec::with_capacity(64);
        bytes.push(FORMAT);
        bytes.extend_from_slice(&partition.to_le_bytes());
        put_var(&mut bytes, count);
        let after_count = bytes.len();
        put_var(&mut bytes, epoch);
        put_var(&mut bytes, view.map_or(0, |v| v + 1));
        put_var(&mut bytes, leader.map_or(0, |n| u64::from(n) + 1));
        bytes.push(members.len() as u8);
        for m in &members {
            m.encode(&mut bytes);
        }
        if longest(bytes.len(), count) > MAX_ENTRY {
            return Err(PlacementError::Invalid("an entry longer than MAX_ENTRY"));
        }
        Ok(Entry::from_inner(Inner {
            hash: fnv1a64(&bytes),
            bytes,
            partition,
            count,
            epoch,
            view,
            leader,
            members,
            after_count,
        }))
    }

    /// The entry these bytes encode, with any fields of later versions.
    pub fn decode(bytes: &[u8]) -> Result<Entry, PlacementError> {
        if bytes.len() > MAX_ENTRY {
            return Err(PlacementError::Malformed("an entry longer than MAX_ENTRY"));
        }
        let mut r = Reader::new(bytes);
        if r.u8()? != FORMAT {
            return Err(PlacementError::Malformed("an entry not of format 1"));
        }
        let partition = r.u32()?;
        let count = r.var()?;
        let after_count = r.at;
        let epoch = r.var()?;
        let view = r.var()?.checked_sub(1);
        let leader = match r.var()? {
            0 => None,
            n if n <= u64::from(u16::MAX) => Some((n - 1) as NodeId),
            _ => return Err(PlacementError::Malformed("a leader past 65,534")),
        };
        let n = usize::from(r.u8()?);
        if n == 0 || n > MAX_MEMBERS {
            return Err(PlacementError::Malformed(
                "an entry without 1 to 15 members",
            ));
        }
        let mut members = Vec::with_capacity(n);
        for _ in 0..n {
            members.push(Member::decode(&mut r)?);
        }
        skip_extensions(&mut r)?;
        check(partition, view, leader, &members)?;
        if longest(bytes.len(), count) > MAX_ENTRY {
            return Err(PlacementError::Malformed("an entry longer than MAX_ENTRY"));
        }
        Ok(Entry::from_inner(Inner {
            bytes: bytes.to_vec(),
            hash: fnv1a64(bytes),
            partition,
            count,
            epoch,
            view,
            leader,
            members,
            after_count,
        }))
    }

    fn from_inner(inner: Inner) -> Entry {
        Entry(Arc::new(inner))
    }

    /// The same entry with another count: the rest of its bytes, fields of
    /// later versions included, are kept as they are.
    ///
    /// A table takes a count only through [`Table::write_own`] and
    /// [`Table::correct`]; this is the step they use, public for tests and
    /// tools that build entries. An entry given a count by any other path
    /// outranks what it should not, and nothing in the merge can tell.
    ///
    /// [`Table::write_own`]: super::Table::write_own
    /// [`Table::correct`]: super::Table::correct
    pub fn with_count(&self, count: u64) -> Entry {
        let old = &self.0;
        let mut bytes = Vec::with_capacity(old.bytes.len() + 9);
        bytes.extend_from_slice(&old.bytes[..COUNT_AT]);
        put_var(&mut bytes, count);
        let after_count = bytes.len();
        bytes.extend_from_slice(&old.bytes[old.after_count..]);
        Entry::from_inner(Inner {
            hash: fnv1a64(&bytes),
            bytes,
            partition: old.partition,
            count,
            epoch: old.epoch,
            view: old.view,
            leader: old.leader,
            members: old.members.clone(),
            after_count,
        })
    }

    /// The entry's bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0.bytes
    }

    /// [`fnv1a64`] of the entry's bytes.
    pub fn hash(&self) -> u64 {
        self.0.hash
    }

    /// The partition.
    pub fn partition(&self) -> u32 {
        self.0.partition
    }

    /// The count: raised only to pass a wrong entry, never by a change of
    /// members or leader.
    pub fn count(&self) -> u64 {
        self.0.count
    }

    /// The epoch of the partition's record: it rises with each change of
    /// members.
    pub fn epoch(&self) -> u64 {
        self.0.epoch
    }

    /// The view the leader was heard in, if one was.
    pub fn view(&self) -> Option<u64> {
        self.0.view
    }

    /// The leader as last heard of.
    pub fn leader(&self) -> Option<NodeId> {
        self.0.leader
    }

    /// The members, in the record's order.
    pub fn members(&self) -> &[Member] {
        &self.0.members
    }

    /// Whether `node` is a member.
    pub fn is_member(&self, node: NodeId) -> bool {
        self.0.members.iter().any(|m| m.node == node)
    }

    /// Whether the two entries differ in what the first version reads of
    /// them: the epoch, the record (each member's node, stint and addresses,
    /// in order), the view or the leader. The count and fields of later
    /// versions are not contents.
    pub fn other_contents(&self, other: &Entry) -> bool {
        let (a, b) = (&self.0, &other.0);
        a.epoch != b.epoch || a.view != b.view || a.leader != b.leader || a.members != b.members
    }

    /// Whether this entry, held in a table's slot, disagrees with `own`, the
    /// entry a partition's primary holds for itself: it has other contents
    /// and either outranks `own` or ties it on count, epoch and view.
    ///
    /// This is what arms the primary's check; a slot that `own` outranks is
    /// passed by the ordinary write.
    pub fn disagrees(&self, own: &Entry) -> bool {
        self.other_contents(own)
            && (self > own
                || (self.count(), self.epoch(), self.view())
                    == (own.count(), own.epoch(), own.view()))
    }

    fn key(&self) -> (u64, u64, Option<u64>, u64, &[u8]) {
        let e = &self.0;
        (e.count, e.epoch, e.view, e.hash, &e.bytes)
    }
}

/// The entry's length were its count at its longest.
fn longest(len: usize, count: u64) -> usize {
    len - var_len(count) + 10
}

/// The rules every entry keeps, however it was made.
fn check(
    partition: u32,
    view: Option<u64>,
    leader: Option<NodeId>,
    members: &[Member],
) -> Result<(), PlacementError> {
    if partition >= MAX_PARTITIONS {
        return Err(PlacementError::Invalid("a partition past MAX_PARTITIONS"));
    }
    if members.is_empty() || members.len() > MAX_MEMBERS {
        return Err(PlacementError::Invalid("an entry without 1 to 15 members"));
    }
    for (i, m) in members.iter().enumerate() {
        if members[..i].iter().any(|o| o.node == m.node) {
            return Err(PlacementError::Invalid("two members of one node"));
        }
    }
    if let Some(l) = leader
        && !members.iter().any(|m| m.node == l)
    {
        return Err(PlacementError::Invalid("a leader that is not a member"));
    }
    if view.is_some() && leader.is_none() {
        return Err(PlacementError::Invalid("a view without a leader"));
    }
    if view == Some(u64::MAX) {
        return Err(PlacementError::Invalid("the view u64::MAX"));
    }
    Ok(())
}

/// Reads the fields of later versions to the end: each an id, a length and
/// that many bytes.
fn skip_extensions(r: &mut Reader<'_>) -> Result<(), PlacementError> {
    while r.left() > 0 {
        r.var()?;
        let len = r.var()?;
        let len = usize::try_from(len).map_err(|_| PlacementError::Malformed("ends early"))?;
        r.take(len)?;
    }
    Ok(())
}

/// The order of two entries' keys: count, epoch, view, hash, bytes.
fn order(
    a: (u64, u64, Option<u64>, u64, &[u8]),
    b: (u64, u64, Option<u64>, u64, &[u8]),
) -> Ordering {
    a.cmp(&b)
}

impl PartialEq for Entry {
    fn eq(&self, other: &Entry) -> bool {
        self.0.bytes == other.0.bytes
    }
}

impl Eq for Entry {}

impl PartialOrd for Entry {
    fn partial_cmp(&self, other: &Entry) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Entry {
    fn cmp(&self, other: &Entry) -> Ordering {
        order(self.key(), other.key())
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let e = &self.0;
        let nodes: Vec<NodeId> = e.members.iter().map(|m| m.node).collect();
        f.debug_struct("Entry")
            .field("partition", &e.partition)
            .field("count", &e.count)
            .field("epoch", &e.epoch)
            .field("view", &e.view)
            .field("leader", &e.leader)
            .field("members", &nodes)
            .field("len", &e.bytes.len())
            .field("hash", &format_args!("{:#018x}", e.hash))
            .finish()
    }
}

/// What a node says of itself to the fleet: whether it is draining or caught
/// up, and the nodes it cannot hear.
///
/// # Its bytes
///
/// The format byte 1; the node (2 bytes, little-endian); the version and the
/// counter, each a variable-length integer; a flags byte (bit 0 draining,
/// bit 1 caught up; other bits are carried and not read); the number of
/// nodes unheard, then each (2 bytes), strictly rising. Then fields of later
/// versions, as in an [`Entry`].
///
/// # Its order
///
/// By version, then counter, then [`fnv1a64`] of the bytes, then the bytes.
/// The node raises its version when what it says changes, and its counter at
/// each heartbeat, so a counter that stops rising marks it stale.
#[derive(Clone)]
pub struct NodeEntry(Arc<NodeInner>);

struct NodeInner {
    bytes: Vec<u8>,
    hash: u64,
    node: NodeId,
    version: u64,
    counter: u64,
    flags: u8,
    unheard: Vec<NodeId>,
}

impl NodeEntry {
    /// A node entry with no fields of later versions.
    ///
    /// Refused: node 65,535; unheard nodes not strictly rising, or naming
    /// 65,535 or the node itself; more than [`MAX_ENTRY`] bytes.
    pub fn new(
        node: NodeId,
        version: u64,
        counter: u64,
        draining: bool,
        caught_up: bool,
        unheard: Vec<NodeId>,
    ) -> Result<NodeEntry, PlacementError> {
        check_node(node, &unheard)?;
        let mut bytes = Vec::with_capacity(16 + 2 * unheard.len());
        bytes.push(FORMAT);
        bytes.extend_from_slice(&node.to_le_bytes());
        put_var(&mut bytes, version);
        put_var(&mut bytes, counter);
        let flags = u8::from(draining) | (u8::from(caught_up) << 1);
        bytes.push(flags);
        put_var(&mut bytes, unheard.len() as u64);
        for n in &unheard {
            bytes.extend_from_slice(&n.to_le_bytes());
        }
        if bytes.len() > MAX_ENTRY {
            return Err(PlacementError::Invalid(
                "a node entry longer than MAX_ENTRY",
            ));
        }
        Ok(NodeEntry(Arc::new(NodeInner {
            hash: fnv1a64(&bytes),
            bytes,
            node,
            version,
            counter,
            flags,
            unheard,
        })))
    }

    /// The node entry these bytes encode, with any fields of later versions.
    pub fn decode(bytes: &[u8]) -> Result<NodeEntry, PlacementError> {
        if bytes.len() > MAX_ENTRY {
            return Err(PlacementError::Malformed(
                "a node entry longer than MAX_ENTRY",
            ));
        }
        let mut r = Reader::new(bytes);
        if r.u8()? != FORMAT {
            return Err(PlacementError::Malformed("a node entry not of format 1"));
        }
        let node = r.u16()?;
        let version = r.var()?;
        let counter = r.var()?;
        let flags = r.u8()?;
        let n = r.count(2)?;
        let mut unheard = Vec::with_capacity(n);
        for _ in 0..n {
            unheard.push(r.u16()?);
        }
        skip_extensions(&mut r)?;
        check_node(node, &unheard)?;
        Ok(NodeEntry(Arc::new(NodeInner {
            bytes: bytes.to_vec(),
            hash: fnv1a64(bytes),
            node,
            version,
            counter,
            flags,
            unheard,
        })))
    }

    /// The entry's bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0.bytes
    }

    /// [`fnv1a64`] of the entry's bytes.
    pub fn hash(&self) -> u64 {
        self.0.hash
    }

    /// The node.
    pub fn node(&self) -> NodeId {
        self.0.node
    }

    /// The version: raised when what the node says changes.
    pub fn version(&self) -> u64 {
        self.0.version
    }

    /// The counter: raised at each heartbeat.
    pub fn counter(&self) -> u64 {
        self.0.counter
    }

    /// Whether the node is shedding the partitions it leads.
    pub fn draining(&self) -> bool {
        self.0.flags & 1 != 0
    }

    /// Whether the node's replicas are caught up.
    pub fn caught_up(&self) -> bool {
        self.0.flags & 2 != 0
    }

    /// Whether any partition archive on this node is full or stopped and the
    /// node should be ranked last to lead.
    pub fn archive_full(&self) -> bool {
        self.0.flags & 4 != 0
    }

    /// Returns a copy of this node entry with the `archive_full` flag (bit 2)
    /// set or cleared, preserving any trailing extension fields.
    pub fn with_archive_full(&self, archive_full: bool) -> NodeEntry {
        if self.archive_full() == archive_full {
            return self.clone();
        }
        let flags_at = 3 + var_len(self.0.version) + var_len(self.0.counter);
        let mut bytes = self.0.bytes.clone();
        let flags = if archive_full {
            self.0.flags | 4
        } else {
            self.0.flags & !4
        };
        bytes[flags_at] = flags;
        NodeEntry(Arc::new(NodeInner {
            hash: fnv1a64(&bytes),
            bytes,
            node: self.0.node,
            version: self.0.version,
            counter: self.0.counter,
            flags,
            unheard: self.0.unheard.clone(),
        }))
    }

    /// The nodes this node cannot hear, rising.
    pub fn unheard(&self) -> &[NodeId] {
        &self.0.unheard
    }

    fn key(&self) -> (u64, u64, u64, &[u8]) {
        let e = &self.0;
        (e.version, e.counter, e.hash, &e.bytes)
    }
}

/// The rules every node entry keeps.
fn check_node(node: NodeId, unheard: &[NodeId]) -> Result<(), PlacementError> {
    if !is_node(node) {
        return Err(PlacementError::Invalid("node 65,535"));
    }
    if unheard.windows(2).any(|w| w[0] >= w[1]) {
        return Err(PlacementError::Invalid("unheard nodes not strictly rising"));
    }
    if unheard.iter().any(|&n| n == node || !is_node(n)) {
        return Err(PlacementError::Invalid("an unheard node that cannot be"));
    }
    Ok(())
}

impl PartialEq for NodeEntry {
    fn eq(&self, other: &NodeEntry) -> bool {
        self.0.bytes == other.0.bytes
    }
}

impl Eq for NodeEntry {}

impl PartialOrd for NodeEntry {
    fn partial_cmp(&self, other: &NodeEntry) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for NodeEntry {
    fn cmp(&self, other: &NodeEntry) -> Ordering {
        self.key().cmp(&other.key())
    }
}

impl fmt::Debug for NodeEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let e = &self.0;
        f.debug_struct("NodeEntry")
            .field("node", &e.node)
            .field("version", &e.version)
            .field("counter", &e.counter)
            .field("flags", &e.flags)
            .field("unheard", &e.unheard)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_hashes_are_ordered_by_the_bytes() {
        let low: &[u8] = &[1, 2, 3];
        let high: &[u8] = &[1, 2, 4];
        assert_eq!(
            order((0, 1, Some(2), 9, low), (0, 1, Some(2), 9, high)),
            Ordering::Less
        );
        assert_eq!(
            order((0, 1, Some(2), 9, high), (0, 1, Some(2), 9, low)),
            Ordering::Greater
        );
        assert_eq!(
            order((0, 1, Some(2), 9, low), (0, 1, Some(2), 9, low)),
            Ordering::Equal
        );
        // The hash comes before the bytes, and the view before the hash.
        assert_eq!(
            order((0, 1, Some(2), 10, low), (0, 1, Some(2), 9, high)),
            Ordering::Greater
        );
        assert_eq!(
            order((0, 1, None, 10, high), (0, 1, Some(0), 9, low)),
            Ordering::Less
        );
    }

    #[test]
    fn a_raised_count_never_takes_an_entry_past_the_largest_length() {
        let text = "x".repeat(MAX_ADDRESS);
        let members = (0..MAX_MEMBERS as u16)
            .map(|n| {
                let addresses = [USE_PEER, USE_CLIENT, USE_ADMIN]
                    .iter()
                    .map(|&u| Address::new(u, &text).unwrap())
                    .collect();
                Member::new(n, u64::MAX, addresses).unwrap()
            })
            .collect();
        let e = Entry::new(0, 0, u64::MAX, Some(u64::MAX - 1), Some(0), members).unwrap();
        let raised = e.with_count(u64::MAX);
        assert!(raised.bytes().len() <= MAX_ENTRY);
        assert_eq!(Entry::decode(raised.bytes()).unwrap(), raised);
        assert!(!raised.other_contents(&e));
    }
}
