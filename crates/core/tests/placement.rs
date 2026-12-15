//! The placement of a fleet's partitions, pure: the table's order and merge,
//! the digest that repairs two tables, the ring, the preferred leaders, the
//! planner, a move's next step and a client's routes.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use zero_rs_core::placement::{
    Address, Change, Digest, Entries, Entry, JoinAnswer, Learner, Lists, MAX_ENTRY, MAX_HOPS,
    MAX_MEMBERS, MAX_PARTITIONS, MIN_DIGEST, Marks, Member, MemberState, Merged, MoveStep,
    NodeEntry, NodeId, PlanStop, Routes, Source, Step, Stop, Table, Target, USE_ADMIN, USE_CLIENT,
    USE_PEER, Wait, answer_limit, digest_len, fnv1a64, join, plan, preferred_leaders, ring,
};

/// The cluster identity of every fleet here.
const CLUSTER: u64 = 0x5eed_c1a5_7e40_0001;

/// A small seeded generator (splitmix64), so that every run draws the same
/// values.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            items.swap(i, j);
        }
    }
}

/// A node's address for one use.
fn addr(node: NodeId, port: u16) -> String {
    format!("10.{}.{}.1:{port}", node / 256, node % 256)
}

/// A member with a peer and a client address, and a stint of ten times its
/// number.
fn member(node: NodeId) -> Member {
    let addresses = vec![
        Address::new(USE_PEER, &addr(node, 7100)).unwrap(),
        Address::new(USE_CLIENT, &addr(node, 7000)).unwrap(),
    ];
    Member::new(node, u64::from(node) * 10, addresses).unwrap()
}

/// An entry whose members are `nodes`, in that order.
fn entry(
    p: u32,
    count: u64,
    epoch: u64,
    view: Option<u64>,
    leader: Option<NodeId>,
    nodes: &[NodeId],
) -> Entry {
    let members = nodes.iter().map(|&n| member(n)).collect();
    Entry::new(p, count, epoch, view, leader, members).unwrap()
}

/// The largest entry the first version can encode.
fn largest_entry(p: u32) -> Entry {
    let members = (0..MAX_MEMBERS as u16)
        .map(|i| {
            let node = i * 7 + 1;
            let text = format!("{node:0>128}");
            let addresses = [USE_PEER, USE_CLIENT, USE_ADMIN]
                .iter()
                .map(|&u| Address::new(u, &text).unwrap())
                .collect();
            Member::new(node, u64::MAX, addresses).unwrap()
        })
        .collect();
    Entry::new(
        p,
        u64::MAX - 1,
        u64::MAX,
        Some(u64::MAX - 1),
        Some(1),
        members,
    )
    .unwrap()
}

/// The lists as plain vectors.
fn lists_vec(lists: &Lists) -> Vec<Vec<NodeId>> {
    (0..lists.partitions())
        .map(|p| lists.members(p).to_vec())
        .collect()
}

/// Whether the sharing graph of `lists` is connected: its vertices are the
/// nodes that hold a replica, with an edge where two share a partition.
fn connected(lists: &[Vec<NodeId>]) -> bool {
    let mut parent: BTreeMap<NodeId, NodeId> = BTreeMap::new();
    fn find(parent: &BTreeMap<NodeId, NodeId>, mut x: NodeId) -> NodeId {
        while parent[&x] != x {
            x = parent[&x];
        }
        x
    }
    for list in lists {
        for &n in list {
            parent.entry(n).or_insert(n);
        }
        for pair in list.windows(2) {
            let a = find(&parent, pair[0]);
            let b = find(&parent, pair[1]);
            if a != b {
                parent.insert(a, b);
            }
        }
    }
    let roots: BTreeSet<NodeId> = parent.keys().map(|&n| find(&parent, n)).collect();
    roots.len() <= 1
}

/// How many replicas each node holds.
fn held(lists: &[Vec<NodeId>]) -> BTreeMap<NodeId, u32> {
    let mut counts = BTreeMap::new();
    for list in lists {
        for &n in list {
            *counts.entry(n).or_insert(0) += 1;
        }
    }
    counts
}

/// A fleet grown round `full` nodes: each partition on nodes 1 to `full`,
/// but each of nodes `full + 1` to 64 takes the place of the last of them in
/// `each` partitions, one partition after another; every present leader node
/// 1.
fn grown(partitions: u32, full: NodeId, each: u32) -> Lists {
    let mut lists = vec![(1..=full).collect::<Vec<NodeId>>(); partitions as usize];
    let mut p = 0;
    for node in full + 1..=64 {
        for _ in 0..each {
            let list = &mut lists[p % partitions as usize];
            let last = list.len() - 1;
            list[last] = node;
            p += 1;
        }
    }
    let mut lists = Lists::new(lists).unwrap();
    for p in 0..partitions {
        lists.set_leader(p, Some(1)).unwrap();
    }
    lists
}

/// The ring of nodes 1 to 64 with three replicas, and eight nodes added,
/// each in place of the last member of 20 partitions drawn at random.
fn skewed(partitions: u32) -> Lists {
    let nodes: Vec<NodeId> = (1..=64).collect();
    let mut lists = ring_lists(&nodes, partitions, 3);
    let mut rng = Rng(4_096);
    for extra in 65..=72 {
        for _ in 0..20 {
            let p = rng.below(u64::from(partitions)) as u32;
            let mut members = lists.members(p).to_vec();
            if members.contains(&extra) {
                continue;
            }
            let last = members.len() - 1;
            members[last] = extra;
            lists.set(p, members).unwrap();
        }
    }
    lists
}

/// The ring's lists, each led by its first node.
fn ring_lists(nodes: &[NodeId], partitions: u32, replicas: usize) -> Lists {
    let mut lists = Lists::new(ring(nodes, partitions, replicas).unwrap()).unwrap();
    for p in 0..partitions {
        let first = lists.members(p)[0];
        lists.set_leader(p, Some(first)).unwrap();
    }
    lists
}

/// Feeds the preferred leaders back as the present ones until they stay.
fn settle(lists: &mut Lists, marks: &Marks) -> Vec<Option<NodeId>> {
    let mut last = preferred_leaders(CLUSTER, lists, marks).leaders().to_vec();
    for _ in 0..4 {
        lists.set_leaders(&last).unwrap();
        let next = preferred_leaders(CLUSTER, lists, marks).leaders().to_vec();
        if next == last {
            return last;
        }
        last = next;
    }
    panic!("the preferred leaders did not settle");
}

/// How many partitions each node leads in `leaders`.
fn led(leaders: &[Option<NodeId>]) -> BTreeMap<NodeId, u32> {
    let mut counts = BTreeMap::new();
    for &n in leaders.iter().flatten() {
        *counts.entry(n).or_insert(0) += 1;
    }
    counts
}

/// A node entry with no node unheard.
fn marks_of(node: NodeId, version: u64, unheard: Vec<NodeId>) -> NodeEntry {
    NodeEntry::new(node, version, 0, false, true, unheard).unwrap()
}

// The table: the order, the merge and the writes.

#[test]
fn the_orders_hash_is_plain_fnv1a_and_pinned_on_fixed_bytes() {
    assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);

    let only = Member::new(1, 4, vec![Address::new(USE_CLIENT, "a:1").unwrap()]).unwrap();
    let e = Entry::new(5, 2, 7, Some(3), Some(1), vec![only]).unwrap();
    let bytes: &[u8] = &[
        0x01, // the format
        0x05, 0x00, 0x00, 0x00, // the partition
        0x02, // the count
        0x07, // the epoch
        0x04, // the view, plus one
        0x02, // the leader, plus one
        0x01, // one member
        0x01, 0x00, // its node
        0x04, // its stint
        0x01, // one address
        0x02, 0x03, b'a', b':', b'1', // for clients, three bytes
    ];
    assert_eq!(e.bytes(), bytes);
    assert_eq!(e.hash(), 0xf24a_63ab_95f3_5ba4);
    assert_eq!(Entry::decode(bytes).unwrap(), e);

    let n = NodeEntry::new(3, 2, 9, true, false, vec![1, 4]).unwrap();
    let node_bytes: &[u8] = &[
        0x01, // the format
        0x03, 0x00, // the node
        0x02, // the version
        0x09, // the counter
        0x01, // draining, not caught up
        0x02, 0x01, 0x00, 0x04, 0x00, // two nodes unheard
    ];
    assert_eq!(n.bytes(), node_bytes);
    assert_eq!(n.hash(), 0x09e6_fe7f_0874_9e84);

    // A digest's hash for a range is the hash of each held partition's
    // number and its entry's hash, in order.
    let mut table = Table::new(64).unwrap();
    table.merge(e, Source::Sent).unwrap();
    let digest = table.digest(0).encode();
    assert_eq!(digest.len(), MIN_DIGEST);
    assert_eq!(&digest[..4], &[0, 0, 0, 0]);
    assert_eq!(&digest[4..12], &0x83cd_3e34_68ec_5613u64.to_le_bytes());
    for bucket in 0..16 {
        let at = 12 + 8 * bucket;
        assert_eq!(&digest[at..at + 8], &fnv1a64(b"").to_le_bytes());
    }
    assert!(digest[12 + 8 * 16..].iter().all(|&b| b == 0));
}

#[test]
fn entries_are_ranked_by_count_then_epoch_then_view_then_hash() {
    let nodes = [1, 2, 3];
    let low = entry(0, 0, 5, Some(1), Some(1), &nodes);
    let counted = entry(0, 1, 1, None, Some(1), &nodes);
    assert!(counted > low, "the count comes first");
    let later_epoch = entry(0, 0, 6, None, Some(1), &nodes);
    assert!(later_epoch > low, "then the epoch");
    let later_view = entry(0, 0, 5, Some(2), Some(2), &nodes);
    assert!(later_view > low, "then the view");
    let no_view = entry(0, 0, 5, None, Some(1), &nodes);
    assert!(low > no_view, "no view ranks below every view");

    // Equal count, epoch and view: the hash of the bytes decides.
    let a = entry(0, 0, 5, Some(1), Some(1), &nodes);
    let b = entry(0, 0, 5, Some(1), Some(2), &nodes);
    assert_ne!(a.hash(), b.hash());
    assert_eq!(a > b, a.hash() > b.hash());
    assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
    assert_eq!(a.clone(), a);
}

/// Entries of one partition drawn from small ranges, so that many tie on
/// count, epoch and view.
fn small_entries(rng: &mut Rng, how_many: usize) -> Vec<Entry> {
    (0..how_many)
        .map(|_| {
            let mut nodes = vec![1, 2, 3, 4];
            rng.shuffle(&mut nodes);
            nodes.truncate(1 + rng.below(3) as usize);
            let view = match rng.below(3) {
                0 => None,
                v => Some(v - 1),
            };
            let leader = if view.is_some() || rng.below(2) == 0 {
                Some(rng.pick(&nodes))
            } else {
                None
            };
            entry(0, rng.below(2), rng.below(2), view, leader, &nodes)
        })
        .collect()
}

#[test]
fn the_merge_is_commutative_associative_and_idempotent() {
    let mut rng = Rng(1);
    let pool = small_entries(&mut rng, 40);
    let orders: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for _ in 0..2_000 {
        let three = [(); 3].map(|()| pool[rng.below(pool.len() as u64) as usize].clone());
        let highest = three.iter().max().unwrap().clone();
        for order in orders {
            let mut table = Table::new(1).unwrap();
            for &i in &order {
                table.merge(three[i].clone(), Source::Sent).unwrap();
            }
            assert_eq!(table.get(0).unwrap().entry(), &highest);
        }
        // Idempotent: the same entry again changes nothing.
        let mut table = Table::new(1).unwrap();
        assert_eq!(
            table.merge(highest.clone(), Source::Sent).unwrap(),
            Merged::Adopted
        );
        let version = table.version();
        assert_eq!(
            table.merge(highest.clone(), Source::Sent).unwrap(),
            Merged::Kept
        );
        assert_eq!(table.version(), version);
    }
}

#[test]
fn entries_of_equal_count_epoch_and_view_with_other_contents_settle_on_one() {
    // Two halves of a fleet of seven hold two entries that tie on count,
    // epoch and view and differ in their leader. Whatever reaches a node
    // first, every node keeps the same one.
    let a = entry(3, 0, 4, Some(2), Some(1), &[1, 2, 3]);
    let b = entry(3, 0, 4, Some(2), Some(2), &[1, 2, 3]);
    assert!(a.other_contents(&b));
    let winner = a.clone().max(b.clone());
    let mut rng = Rng(31);
    let mut tables: Vec<Table> = (0..7).map(|_| Table::new(8).unwrap()).collect();
    for (i, table) in tables.iter_mut().enumerate() {
        let first = if i < 4 { &a } else { &b };
        table.merge(first.clone(), Source::Own).unwrap();
    }
    for table in &mut tables {
        let mut arrivals = vec![a.clone(), b.clone(), a.clone(), b.clone()];
        rng.shuffle(&mut arrivals);
        for e in arrivals {
            table.merge(e, Source::Sent).unwrap();
        }
    }
    for table in &tables {
        assert_eq!(table.get(3).unwrap().entry(), &winner);
    }
}

#[test]
fn other_contents_compares_only_the_fields_of_the_first_version() {
    let e = entry(2, 0, 4, Some(1), Some(1), &[1, 2, 3]);
    // A later version adds a field: carried and hashed, never compared.
    let mut longer = e.bytes().to_vec();
    longer.extend_from_slice(&[0x01, 0x02, 0xaa, 0xbb]);
    let extended = Entry::decode(&longer).unwrap();
    assert_eq!(extended.bytes(), &longer[..]);
    assert_ne!(extended, e);
    assert_ne!(extended.hash(), e.hash());
    assert!(!extended.other_contents(&e));
    assert!(!e.other_contents(&extended));

    // The count is not a content.
    assert!(!e.with_count(5).other_contents(&e));
    // The epoch, the record, the view and the leader are.
    assert!(entry(2, 0, 5, Some(1), Some(1), &[1, 2, 3]).other_contents(&e));
    assert!(entry(2, 0, 4, Some(1), Some(1), &[1, 2, 4]).other_contents(&e));
    assert!(entry(2, 0, 4, Some(1), Some(1), &[1, 3, 2]).other_contents(&e));
    assert!(entry(2, 0, 4, Some(2), Some(1), &[1, 2, 3]).other_contents(&e));
    assert!(entry(2, 0, 4, Some(1), Some(2), &[1, 2, 3]).other_contents(&e));
    let moved = Member::new(3, 99, vec![Address::new(USE_CLIENT, "x:1").unwrap()]).unwrap();
    let restinted = Entry::new(2, 0, 4, Some(1), Some(1), vec![member(1), member(2), moved]);
    assert!(restinted.unwrap().other_contents(&e));
}

#[test]
fn the_check_is_armed_only_when_the_slot_disagrees_with_the_primary() {
    let own = entry(1, 2, 5, Some(3), Some(1), &[1, 2, 3]);
    let mut extended = own.bytes().to_vec();
    extended.extend_from_slice(&[0x07, 0x01, 0x00]);
    let same_fields = Entry::decode(&extended).unwrap();
    let rows: [(&str, Entry, bool); 8] = [
        ("the slot holds the primary's own entry", own.clone(), false),
        (
            "a higher epoch with another record",
            entry(1, 0, 9, None, Some(4), &[4, 5, 6]),
            false,
        ),
        (
            "a higher count with another record",
            entry(1, 3, 1, None, Some(4), &[4, 5, 6]),
            true,
        ),
        (
            "a higher count, the same contents",
            own.with_count(3),
            false,
        ),
        (
            "the same count, epoch and view, another leader",
            entry(1, 2, 5, Some(3), Some(2), &[1, 2, 3]),
            true,
        ),
        (
            "the same count, epoch and view, another record",
            entry(1, 2, 5, Some(3), Some(1), &[1, 2, 4]),
            true,
        ),
        (
            "a lower epoch with another record",
            entry(1, 2, 4, Some(9), Some(4), &[4, 5, 6]),
            false,
        ),
        (
            "the same first-version fields, a field added later",
            same_fields,
            false,
        ),
    ];
    // The primary's own entry has count 2, so a wrong entry of count 0 does
    // not outrank it, whatever its epoch: the second row.
    for (what, slot, armed) in rows {
        assert_eq!(slot.disagrees(&own), armed, "{what}");
        let mut table = Table::new(4).unwrap();
        table.merge(slot, Source::Sent).unwrap();
        assert_eq!(table.disagrees(&own), armed, "{what}, through the table");
    }
    assert!(!Table::new(4).unwrap().disagrees(&own), "an empty slot");
}

#[test]
fn a_holder_writes_only_to_outrank_and_takes_the_slots_count() {
    let own = entry(0, 0, 5, Some(2), Some(1), &[1, 2, 3]);

    // An empty slot takes the holder's entry.
    let mut table = Table::new(1).unwrap();
    assert_eq!(table.write_own(own.clone()).unwrap(), Merged::Adopted);
    assert_eq!(table.get(0).unwrap().entry(), &own);
    assert_eq!(table.get(0).unwrap().source(), Source::Own);
    // The same again writes nothing.
    assert_eq!(table.write_own(own.clone()).unwrap(), Merged::Kept);

    // A relayed entry of an older epoch with a higher count: the holder's
    // record is newer, so it writes its own with that count.
    let mut table = Table::new(1).unwrap();
    table
        .merge(entry(0, 3, 4, Some(7), Some(2), &[1, 2, 4]), Source::Sent)
        .unwrap();
    assert_eq!(table.write_own(own.clone()).unwrap(), Merged::Adopted);
    let slot = table.get(0).unwrap();
    assert_eq!(slot.entry().count(), 3);
    assert_eq!(slot.entry().epoch(), 5);
    assert!(!slot.entry().other_contents(&own));

    // A slot of a newer epoch: the holder is behind, takes no count, and
    // writes nothing, since its entry does not outrank the slot.
    let mut table = Table::new(1).unwrap();
    let newer = entry(0, 0, 6, Some(1), Some(4), &[2, 3, 4]);
    table.merge(newer.clone(), Source::Sent).unwrap();
    assert_eq!(table.write_own(own.clone()).unwrap(), Merged::Kept);
    assert_eq!(table.get(0).unwrap().entry(), &newer);

    // After a restart the slot holds what the hint file gave, with a count:
    // the first write takes it.
    let mut table = Table::new(1).unwrap();
    table
        .merge(entry(0, 4, 5, Some(2), Some(1), &[1, 2, 3]), Source::Hint)
        .unwrap();
    let later = entry(0, 0, 5, Some(3), Some(2), &[1, 2, 3]);
    assert_eq!(table.write_own(later).unwrap(), Merged::Adopted);
    assert_eq!(table.get(0).unwrap().entry().count(), 4);
    assert_eq!(table.get(0).unwrap().entry().view(), Some(3));

    // A partition outside the table is refused.
    let outside = entry(1, 0, 5, Some(2), Some(1), &[1, 2, 3]);
    assert!(Table::new(1).unwrap().write_own(outside).is_err());
}

#[test]
fn a_correction_sets_its_count_against_the_slot_as_it_merges() {
    let own = entry(0, 0, 5, Some(2), Some(1), &[1, 2, 3]);

    // A wrong entry: count 0, an epoch above the group's, another record.
    let mut table = Table::new(1).unwrap();
    table
        .merge(entry(0, 0, 9, None, Some(7), &[7, 8, 9]), Source::Hint)
        .unwrap();
    assert!(table.disagrees(&own));
    assert_eq!(table.correct(own.clone()).unwrap(), Merged::Adopted);
    let slot = table.get(0).unwrap();
    assert_eq!(slot.entry().count(), 1);
    assert_eq!(slot.entry().epoch(), 5);
    assert_eq!(slot.source(), Source::Own);
    assert!(!table.disagrees(&own.with_count(1)));

    // The slot changed between the primary's read and the merge: the count
    // is set against what the slot holds at the merge.
    let mut table = Table::new(1).unwrap();
    table
        .merge(entry(0, 2, 9, None, Some(7), &[7, 8, 9]), Source::Sent)
        .unwrap();
    table
        .merge(entry(0, 5, 9, None, Some(8), &[7, 8, 9]), Source::Sent)
        .unwrap();
    assert_eq!(table.correct(own.clone()).unwrap(), Merged::Adopted);
    assert_eq!(table.get(0).unwrap().entry().count(), 6);

    // A slot that agrees: nothing is raised.
    let mut table = Table::new(1).unwrap();
    table.write_own(own.clone()).unwrap();
    assert_eq!(table.correct(own.clone()).unwrap(), Merged::Kept);
    assert_eq!(table.get(0).unwrap().entry().count(), 0);

    // At the largest count nothing can pass it: the primary raises nothing.
    let mut table = Table::new(1).unwrap();
    let stuck = entry(0, u64::MAX, 9, None, Some(7), &[7, 8, 9]);
    table.merge(stuck.clone(), Source::Sent).unwrap();
    assert_eq!(table.correct(own).unwrap(), Merged::AtLimit);
    assert_eq!(table.get(0).unwrap().entry(), &stuck);
}

#[test]
fn each_slot_carries_the_table_version_at_which_it_changed() {
    let mut table = Table::new(4).unwrap();
    assert_eq!(table.version(), 0);
    table
        .merge(entry(0, 0, 1, None, Some(1), &[1, 2, 3]), Source::Formation)
        .unwrap();
    table
        .merge(entry(1, 0, 1, None, Some(2), &[2, 3, 4]), Source::Formation)
        .unwrap();
    assert_eq!(table.version(), 2);
    assert_eq!(table.get(0).unwrap().version(), 1);
    assert_eq!(table.get(1).unwrap().version(), 2);
    // A merge that keeps the slot raises nothing.
    table
        .merge(entry(0, 0, 0, None, Some(1), &[1, 2, 3]), Source::Sent)
        .unwrap();
    assert_eq!(table.version(), 2);
    table
        .merge(entry(0, 0, 2, Some(1), Some(2), &[1, 2, 3]), Source::Sent)
        .unwrap();
    assert_eq!(table.version(), 3);
    assert_eq!(table.get(0).unwrap().version(), 3);
    assert_eq!(table.get(1).unwrap().version(), 2);
    table.merge_node(marks_of(4, 1, vec![]), Source::Sent);
    assert_eq!(table.version(), 4);
    assert_eq!(table.node(4).unwrap().version(), 4);
}

#[test]
fn a_slot_of_equal_bytes_keeps_the_higher_source_whatever_came_first() {
    let e = entry(0, 0, 1, Some(0), Some(1), &[1, 2, 3]);
    let mut first = Table::new(1).unwrap();
    first.merge(e.clone(), Source::Sent).unwrap();
    first.merge(e.clone(), Source::Own).unwrap();
    let mut second = Table::new(1).unwrap();
    second.merge(e.clone(), Source::Own).unwrap();
    second.merge(e, Source::Sent).unwrap();
    assert_eq!(first.get(0).unwrap().source(), Source::Own);
    assert_eq!(second.get(0).unwrap().source(), Source::Own);
    assert!(Source::Formation < Source::Hint);
    assert!(Source::Hint < Source::Sent);
    assert!(Source::Sent < Source::Own);
}

#[test]
fn a_merge_of_equal_bytes_from_a_higher_source_says_the_source_rose_and_moves_no_version() {
    let e = entry(1, 0, 3, Some(1), Some(1), &[1, 2, 3]);
    let mut table = Table::new(4).unwrap();
    assert_eq!(
        table.merge(e.clone(), Source::Hint).unwrap(),
        Merged::Adopted
    );
    let version = table.version();
    assert_eq!(
        table.merge(e.clone(), Source::Sent).unwrap(),
        Merged::Raised
    );
    let slot = table.get(1).unwrap();
    assert_eq!(slot.source(), Source::Sent);
    assert_eq!(slot.version(), version);
    assert_eq!(table.version(), version);
    assert_eq!(table.merge(e.clone(), Source::Sent).unwrap(), Merged::Kept);
    assert_eq!(
        table.merge(e.clone(), Source::Formation).unwrap(),
        Merged::Kept
    );
    assert_eq!(table.write_own(e.clone()).unwrap(), Merged::Raised);
    assert_eq!(table.get(1).unwrap().source(), Source::Own);
    assert_eq!(table.write_own(e).unwrap(), Merged::Kept);
    assert_eq!(table.version(), version);
    // Node entries the same.
    let n = marks_of(5, 2, vec![]);
    assert_eq!(
        table.merge_node(n.clone(), Source::Formation),
        Merged::Adopted
    );
    let version = table.version();
    assert_eq!(table.merge_node(n.clone(), Source::Sent), Merged::Raised);
    assert_eq!(table.merge_node(n, Source::Hint), Merged::Kept);
    let slot = table.node(5).unwrap();
    assert_eq!(slot.source(), Source::Sent);
    assert_eq!(slot.version(), version);
    assert_eq!(table.version(), version);
}

#[test]
fn retain_nodes_drops_the_named_slots_and_raises_the_version_once() {
    let mut table = Table::new(1).unwrap();
    for node in [2, 5, 9] {
        table.merge_node(marks_of(node, 1, vec![]), Source::Sent);
    }
    assert_eq!(table.node_count(), 3);
    let version = table.version();

    assert_eq!(table.retain_nodes(|_| true), 0);
    assert_eq!(table.version(), version);

    assert_eq!(table.retain_nodes(|node| node == 5), 2);
    assert_eq!(table.node_count(), 1);
    assert!(table.node(5).is_some());
    assert!(table.node(2).is_none());
    assert_eq!(table.version(), version + 1);

    // A dropped node's entry is taken again as any new one.
    assert_eq!(
        table.merge_node(marks_of(2, 1, vec![]), Source::Sent),
        Merged::Adopted
    );
}

#[test]
fn node_entries_merge_by_version_then_counter() {
    let mut table = Table::new(1).unwrap();
    let first = NodeEntry::new(9, 1, 50, false, true, vec![]).unwrap();
    let ticked = NodeEntry::new(9, 1, 51, false, true, vec![]).unwrap();
    let marked = NodeEntry::new(9, 2, 10, true, true, vec![3]).unwrap();
    assert_eq!(
        table.merge_node(first.clone(), Source::Sent),
        Merged::Adopted
    );
    assert_eq!(
        table.merge_node(ticked.clone(), Source::Sent),
        Merged::Adopted
    );
    assert_eq!(table.merge_node(first, Source::Sent), Merged::Kept);
    assert_eq!(
        table.merge_node(marked.clone(), Source::Sent),
        Merged::Adopted
    );
    assert_eq!(table.merge_node(ticked, Source::Sent), Merged::Kept);
    assert_eq!(table.node(9).unwrap().entry(), &marked);
    assert_eq!(table.nodes().count(), 1);
}

#[test]
fn an_entry_that_breaks_a_rule_is_refused() {
    let m = |n: NodeId| member(n);
    let refused = [
        Entry::new(0, 0, 1, None, None, vec![]),
        Entry::new(0, 0, 1, None, None, (1..=16).map(m).collect()),
        Entry::new(0, 0, 1, None, None, vec![m(1), m(1)]),
        Entry::new(0, 0, 1, None, Some(4), vec![m(1), m(2)]),
        Entry::new(0, 0, 1, Some(1), None, vec![m(1), m(2)]),
        Entry::new(0, 0, 1, Some(u64::MAX), Some(1), vec![m(1)]),
        Entry::new(MAX_PARTITIONS, 0, 1, None, None, vec![m(1)]),
    ];
    for (i, r) in refused.into_iter().enumerate() {
        assert!(r.is_err(), "row {i}");
    }
    assert!(Member::new(u16::MAX, 0, vec![Address::new(USE_PEER, "a:1").unwrap()]).is_err());
    assert!(Member::new(1, 0, vec![]).is_err());
    let a = |u: u8| Address::new(u, "a:1").unwrap();
    assert!(Member::new(1, 0, vec![a(1), a(2), a(3), a(4)]).is_err());
    assert!(Member::new(1, 0, vec![a(1), a(1)]).is_err());
    assert!(Address::new(0, "a:1").is_err());
    assert!(Address::new(USE_PEER, "").is_err());
    assert!(Address::new(USE_PEER, &"x".repeat(129)).is_err());
    assert!(Address::new(USE_PEER, &"x".repeat(128)).is_ok());
    assert!(Entry::new(0, 0, 1, None, None, (1..=15).map(m).collect()).is_ok());

    assert!(NodeEntry::new(u16::MAX, 0, 0, false, true, vec![]).is_err());
    assert!(NodeEntry::new(3, 0, 0, false, true, vec![3]).is_err());
    assert!(NodeEntry::new(3, 0, 0, false, true, vec![4, 2]).is_err());
    assert!(NodeEntry::new(3, 0, 0, false, true, vec![2, 2]).is_err());
    assert!(NodeEntry::new(3, 0, 0, false, true, vec![u16::MAX]).is_err());

    // An entry past the largest length is refused at decode.
    let e = entry(0, 0, 1, None, Some(1), &[1]);
    let mut long = e.bytes().to_vec();
    let room = MAX_ENTRY - long.len();
    long.push(0x01);
    let mut len = Vec::new();
    zero_rs_core::record::put_var(&mut len, room as u64);
    long.extend_from_slice(&len);
    long.resize(long.len() + room, 0);
    assert!(long.len() > MAX_ENTRY);
    assert!(Entry::decode(&long).is_err());
    assert!(largest_entry(0).bytes().len() <= MAX_ENTRY);
}

#[test]
fn decoding_is_total_on_mutated_and_truncated_bytes() {
    let mut rng = Rng(77);
    let e = entry(9, 3, 4, Some(5), Some(2), &[1, 2, 3]);
    let n = NodeEntry::new(4, 7, 8, true, false, vec![1, 2, 9]).unwrap();
    let mut table = Table::new(128).unwrap();
    table.merge(e.clone(), Source::Sent).unwrap();
    table.merge_node(n.clone(), Source::Sent);
    let answer = table.answer(&Table::new(128).unwrap().digest(0)).encode();
    let digest = table.digest(3).encode();
    for round in 0..4_000 {
        let source: &[u8] = match round % 4 {
            0 => e.bytes(),
            1 => n.bytes(),
            2 => &answer,
            _ => &digest,
        };
        let mut bytes = source.to_vec();
        match rng.below(3) {
            0 => {
                let at = rng.below(bytes.len() as u64) as usize;
                bytes[at] ^= 1 << rng.below(8);
            }
            1 => bytes.truncate(rng.below(bytes.len() as u64) as usize),
            _ => {
                let at = rng.below(bytes.len() as u64 + 1) as usize;
                bytes.insert(at, rng.next() as u8);
            }
        }
        if let Ok(d) = Entry::decode(&bytes) {
            assert_eq!(d.bytes(), &bytes[..]);
            assert_eq!(Entry::decode(d.bytes()).unwrap(), d);
        }
        if let Ok(d) = NodeEntry::decode(&bytes) {
            assert_eq!(d.bytes(), &bytes[..]);
        }
        if let Ok(d) = Entries::decode(&bytes) {
            assert_eq!(Entries::decode(&d.encode()).unwrap(), d);
        }
        if let Ok(d) = Digest::decode(&bytes, 128) {
            assert_eq!(d.encode().len(), digest_len(128));
        }
    }
}

// The digest.

#[test]
fn a_digest_has_one_legal_length_for_each_partition_count() {
    assert_eq!(digest_len(1), 512);
    assert_eq!(digest_len(3_008), 512);
    assert_eq!(digest_len(3_009), 516);
    assert_eq!(digest_len(4_096), 644);
    assert_eq!(digest_len(65_536), 4 + 8 * (1_024 + 16));
    assert_eq!(answer_limit(4_096), 16 * 644);
    for partitions in [1, 63, 64, 65, 3_008, 3_009, 4_096, 5_000] {
        let table = Table::new(partitions).unwrap();
        let bytes = table.digest(0).encode();
        assert_eq!(bytes.len(), digest_len(partitions));
        assert!(Digest::decode(&bytes, partitions).is_ok());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(Digest::decode(&longer, partitions).is_err());
        assert!(Digest::decode(&bytes[..bytes.len() - 1], partitions).is_err());
    }
    // A digest made for another count of partitions is refused.
    let bytes = Table::new(4_096).unwrap().digest(0).encode();
    assert!(Digest::decode(&bytes, 4_160).is_err());
}

#[test]
fn a_digest_with_a_resume_point_outside_the_table_is_refused() {
    let table = Table::new(100).unwrap();
    let good = table.digest(99).encode();
    assert_eq!(Digest::decode(&good, 100).unwrap().resume(), 99);
    let node_point = MAX_PARTITIONS + 7;
    let good = table.digest(node_point).encode();
    assert_eq!(Digest::decode(&good, 100).unwrap().resume(), node_point);
    for bad in [
        100,
        MAX_PARTITIONS - 1,
        MAX_PARTITIONS + u32::from(u16::MAX),
    ] {
        let mut bytes = good.clone();
        bytes[..4].copy_from_slice(&bad.to_le_bytes());
        assert!(Digest::decode(&bytes, 100).is_err(), "resume {bad}");
    }
}

#[test]
fn equal_tables_answer_nothing() {
    let mut a = Table::new(256).unwrap();
    for p in 0..256 {
        a.merge(entry(p, 0, 1, None, Some(1), &[1, 2, 3]), Source::Formation)
            .unwrap();
    }
    a.merge_node(marks_of(1, 1, vec![]), Source::Sent);
    let mut b = Table::new(256).unwrap();
    for p in (0..256).rev() {
        b.merge(entry(p, 0, 1, None, Some(1), &[1, 2, 3]), Source::Sent)
            .unwrap();
    }
    b.merge_node(marks_of(1, 1, vec![]), Source::Own);
    let answer = a.answer(&b.digest(0));
    assert!(answer.entries().is_empty());
    assert!(answer.nodes().is_empty());
    assert_eq!(answer.cut(), None);
    assert_eq!(a.digest(0), b.digest(0));
}

#[test]
fn the_largest_legal_entry_fits_the_smallest_answer() {
    let mut full = Table::new(1).unwrap();
    full.merge(largest_entry(0), Source::Sent).unwrap();
    let empty = Table::new(1).unwrap();
    let digest = empty.digest(0);
    assert_eq!(digest.encode().len(), MIN_DIGEST);
    let answer = full.answer(&digest);
    assert_eq!(answer.entries().len(), 1);
    assert_eq!(answer.cut(), None);
    assert!(answer.encode().len() <= answer_limit(1));
}

#[test]
fn an_answer_is_never_longer_than_sixteen_times_its_digest() {
    for partitions in [1, 64, 700, 4_096] {
        let mut full = Table::new(partitions).unwrap();
        for p in 0..partitions {
            full.merge(largest_entry(p), Source::Sent).unwrap();
        }
        for node in 0..1_000 {
            let unheard: Vec<NodeId> = (1_000..1_000 + node % 50).collect();
            full.merge_node(marks_of(node, 1, unheard), Source::Sent);
        }
        let empty = Table::new(partitions).unwrap();
        let mut resume = 0;
        for _ in 0..3 {
            let digest = empty.digest(resume);
            let len = digest.encode().len();
            let answer = full.answer(&digest);
            assert!(
                answer.encode().len() <= 16 * len,
                "an answer of {} bytes to a digest of {len}",
                answer.encode().len()
            );
            assert!(!answer.entries().is_empty() || !answer.nodes().is_empty());
            assert!(
                answer.cut().is_some(),
                "a whole table does not fit one answer"
            );
            resume = answer.cut().unwrap();
        }
    }
}

#[test]
fn a_cut_answer_is_resumed_by_the_next_digest_until_the_tables_agree() {
    let partitions = 1_024;
    let mut full = Table::new(partitions).unwrap();
    let mut rng = Rng(5);
    let mut total = 0;
    for p in 0..partitions {
        let mut nodes: Vec<NodeId> = (1..=12).collect();
        rng.shuffle(&mut nodes);
        nodes.truncate(3);
        let e = entry(p, 0, 1 + rng.below(4), Some(1), Some(nodes[0]), &nodes);
        total += e.bytes().len() + 2;
        full.merge(e, Source::Own).unwrap();
    }
    for node in 1..=40 {
        let e = marks_of(node, 3, vec![]);
        total += e.bytes().len() + 2;
        full.merge_node(e, Source::Own);
    }
    let mut asker = Table::new(partitions).unwrap();
    let limit = answer_limit(partitions);
    let bound = total.div_ceil(limit - 256) + 1;
    let mut resume = 0;
    let mut rounds = 0;
    while asker.digest(0) != full.digest(0) {
        rounds += 1;
        assert!(rounds <= bound, "{rounds} rounds, the bound is {bound}");
        let digest = asker.digest(resume);
        let answer = full.answer(&digest);
        assert!(answer.encode().len() <= limit);
        assert_eq!(answer.start(), resume);
        asker.take(&answer, Source::Sent);
        // The asker held nothing the answerer lacks.
        let back = asker.back(&answer);
        assert!(back.entries().is_empty() && back.nodes().is_empty());
        resume = answer.cut().unwrap_or(0);
    }
    println!("{rounds} rounds for {total} bytes, the bound {bound}");
    assert!(rounds > 1, "the table needed more than one answer");
}

#[test]
fn what_the_asker_holds_higher_is_sent_back() {
    let partitions = 600;
    let mut a = Table::new(partitions).unwrap();
    let mut b = Table::new(partitions).unwrap();
    for p in 0..partitions {
        let older = entry(p, 0, 1, None, Some(1), &[1, 2, 3]);
        let newer = entry(p, 0, 2, Some(1), Some(2), &[1, 2, 3]);
        match p % 3 {
            0 => {
                a.merge(newer, Source::Own).unwrap();
            }
            1 => {
                b.merge(newer, Source::Own).unwrap();
                a.merge(older, Source::Sent).unwrap();
            }
            _ => {
                a.merge(older.clone(), Source::Sent).unwrap();
                b.merge(older, Source::Sent).unwrap();
            }
        }
    }
    b.merge_node(marks_of(5, 2, vec![]), Source::Own);
    let mut resume = 0;
    for _ in 0..50 {
        if a.digest(0) == b.digest(0) {
            break;
        }
        let answer = a.answer(&b.digest(resume));
        b.take(&answer, Source::Sent);
        let back = b.back(&answer);
        assert!(back.encode().len() <= answer_limit(partitions));
        a.take(&back, Source::Sent);
        resume = answer.cut().unwrap_or(0);
    }
    assert_eq!(a.digest(0), b.digest(0));
    for p in 0..partitions {
        assert_eq!(
            a.get(p).unwrap().entry().epoch(),
            if p % 3 == 2 { 1 } else { 2 }
        );
    }
    assert!(a.node(5).is_some());
}

// The ring.

#[test]
fn the_ring_places_each_partition_on_consecutive_nodes_evenly_and_connected() {
    let mut checked = 0u64;
    for n in 1..=32u16 {
        // Node numbers with gaps, given out of order.
        let mut nodes: Vec<NodeId> = (0..n).map(|i| 3 * i + 2).collect();
        nodes.reverse();
        let mut sorted = nodes.clone();
        sorted.sort_unstable();
        for r in 1..=5usize.min(usize::from(n)) {
            for partitions in 1..=1_024u32 {
                let lists = ring(&nodes, partitions, r).unwrap();
                assert_eq!(lists.len(), partitions as usize);
                let mut primaries = vec![0u32; usize::from(n)];
                let mut replicas = vec![0u32; usize::from(n)];
                // A union-find over the nodes' places in the sorted order.
                let mut parent: Vec<usize> = (0..usize::from(n)).collect();
                fn find(parent: &mut [usize], mut x: usize) -> usize {
                    while parent[x] != x {
                        parent[x] = parent[parent[x]];
                        x = parent[x];
                    }
                    x
                }
                for list in &lists {
                    assert_eq!(list.len(), r);
                    let first = sorted.binary_search(&list[0]).unwrap();
                    for (j, &node) in list.iter().enumerate() {
                        let at = (first + j) % usize::from(n);
                        assert_eq!(node, sorted[at]);
                        replicas[at] += 1;
                        let (a, b) = (find(&mut parent, first), find(&mut parent, at));
                        parent[a] = b;
                    }
                    primaries[first] += 1;
                }
                let mut roots = BTreeSet::new();
                for (at, &c) in replicas.iter().enumerate() {
                    if c > 0 {
                        roots.insert(find(&mut parent, at));
                    }
                }
                let (lo, hi) = (partitions / u32::from(n), partitions.div_ceil(u32::from(n)));
                assert!(primaries.iter().all(|&c| c >= lo && c <= hi));
                let total = partitions * r as u32;
                let (lo, hi) = (total / u32::from(n), total.div_ceil(u32::from(n)));
                let p = partitions as usize;
                let n_ = usize::from(n);
                let even = p >= n_ || r == 1 || n_.div_ceil(p) < r || n_ <= p * (r - 1) + 1;
                if even {
                    assert!(
                        replicas.iter().all(|&c| c >= lo && c <= hi),
                        "n {n} R {r} P {partitions}: {replicas:?}"
                    );
                } else {
                    // No connected placement is within one of even here: a
                    // connected one covers at most P (R - 1) + 1 < n nodes.
                    assert!(replicas.iter().all(|&c| c <= 2));
                }
                if r >= 2 || n == 1 {
                    assert_eq!(roots.len(), 1, "n {n} R {r} P {partitions}: cut");
                }
                checked += 1;
            }
        }
    }
    println!("{checked} placements checked");
}

#[test]
fn the_ring_refuses_what_it_cannot_place() {
    assert!(ring(&[], 4, 1).is_err());
    assert!(ring(&[1, 2, 3], 0, 1).is_err());
    assert!(ring(&[1, 2, 3], 4, 0).is_err());
    assert!(ring(&[1, 2, 3], 4, 4).is_err());
    assert!(ring(&[1, 2, 2], 4, 2).is_err());
    assert!(ring(&[1, u16::MAX], 4, 2).is_err());
    let many: Vec<NodeId> = (0..20).collect();
    assert!(ring(&many, 4, 16).is_err());
    assert!(ring(&many, 4, 15).is_ok());
    // The design's own example: n 10, R 5, P 5 gives each node 2 or 3.
    let ten: Vec<NodeId> = (0..10).collect();
    let counts = held(&ring(&ten, 5, 5).unwrap());
    assert!(counts.values().all(|&c| (2..=3).contains(&c)), "{counts:?}");
}

// The preferred leaders.

#[test]
fn the_same_lists_and_marks_give_the_same_preferred_leaders() {
    let nodes: Vec<NodeId> = (1..=8).collect();
    let mut rng = Rng(19);
    let mut lists = ring_lists(&nodes, 256, 3);
    for p in 0..256 {
        let present = rng.pick(lists.members(p));
        lists.set_leader(p, Some(present)).unwrap();
    }
    let entries = [
        NodeEntry::new(2, 1, 0, true, true, vec![]).unwrap(),
        NodeEntry::new(5, 1, 0, false, false, vec![]).unwrap(),
        marks_of(6, 3, vec![7]),
    ];
    let mut marks = Marks::new();
    for e in &entries {
        marks.insert(e.clone());
    }
    let mut reversed = Marks::new();
    for e in entries.iter().rev() {
        reversed.insert(e.clone());
    }
    let one = preferred_leaders(CLUSTER, &lists, &marks);
    let two = preferred_leaders(CLUSTER, &lists, &reversed);
    assert_eq!(one.leaders(), two.leaders());
    assert_eq!(one, preferred_leaders(CLUSTER, &lists, &marks));
    // Draining and behind nodes lead nothing.
    assert_eq!(one.count(2), 0);
    assert_eq!(one.count(5), 0);

    // Two tables built from the same entries in other orders agree.
    let mut a = Table::new(256).unwrap();
    let mut b = Table::new(256).unwrap();
    let mut order: Vec<u32> = (0..256).collect();
    for p in &order {
        let leader = lists.leader(*p);
        a.merge(
            entry(*p, 0, 1, Some(1), leader, lists.members(*p)),
            Source::Sent,
        )
        .unwrap();
    }
    rng.shuffle(&mut order);
    for p in &order {
        let leader = lists.leader(*p);
        b.merge(
            entry(*p, 0, 1, Some(1), leader, lists.members(*p)),
            Source::Sent,
        )
        .unwrap();
    }
    for e in &entries {
        a.merge_node(e.clone(), Source::Sent);
    }
    for e in entries.iter().rev() {
        b.merge_node(e.clone(), Source::Sent);
    }
    let from_a = preferred_leaders(CLUSTER, &Lists::from_table(&a), &Marks::from_table(&a, &[]));
    let from_b = preferred_leaders(CLUSTER, &Lists::from_table(&b), &Marks::from_table(&b, &[]));
    assert_eq!(from_a.leaders(), from_b.leaders());
    assert_eq!(from_a.leaders(), one.leaders());
}

#[test]
fn present_leaders_under_the_cap_are_kept_and_the_answer_is_a_fixed_point() {
    let nodes: Vec<NodeId> = (1..=4).collect();
    let lists = ring_lists(&nodes, 8, 3);
    let answer = preferred_leaders(CLUSTER, &lists, &Marks::new());
    let present: Vec<Option<NodeId>> = (0..8).map(|p| lists.leader(p)).collect();
    assert_eq!(answer.leaders(), &present[..]);
    assert_eq!(answer.cap(), 2);
    assert_eq!(answer.floor(), 2);
    assert_eq!(answer.searches(), 0);

    // Whatever the present leaders, the answer fed back comes back the same.
    let nodes: Vec<NodeId> = (1..=9).collect();
    let mut rng = Rng(3);
    for _ in 0..20 {
        let mut lists = ring_lists(&nodes, 100, 3);
        for p in 0..100 {
            let pick = rng.pick(lists.members(p));
            lists.set_leader(p, Some(pick)).unwrap();
        }
        let leaders = settle(&mut lists, &Marks::new());
        let counts = led(&leaders);
        assert!(
            counts.values().all(|&c| (11..=12).contains(&c)),
            "{counts:?}"
        );
    }
}

#[test]
fn one_lists_change_moves_few_preferred_leaders() {
    let nodes: Vec<NodeId> = (1..=16).collect();
    let marks = Marks::new();
    let mut keep = ring_lists(&nodes, 512, 3);
    let base_keep = settle(&mut keep, &marks);
    let mut bare = Lists::new(lists_vec(&keep)).unwrap();
    let base_bare = preferred_leaders(CLUSTER, &bare, &marks).leaders().to_vec();
    let mut rng = Rng(190);
    let (mut most_keep, mut most_bare, mut sum_keep, mut sum_bare) = (0, 0, 0, 0);
    for p in (0..512).step_by(3) {
        let old = keep.members(p).to_vec();
        let mut new = old.clone();
        let out = rng.below(new.len() as u64) as usize;
        let mut to = rng.pick(&nodes);
        while new.contains(&to) {
            to = rng.pick(&nodes);
        }
        new[out] = to;
        keep.set(p, new.clone()).unwrap();
        bare.set(p, new).unwrap();
        let after_keep = preferred_leaders(CLUSTER, &keep, &marks);
        let after_bare = preferred_leaders(CLUSTER, &bare, &marks);
        let moved = |a: &[Option<NodeId>], b: &[Option<NodeId>]| {
            a.iter().zip(b).filter(|(x, y)| x != y).count()
        };
        let k = moved(&base_keep, after_keep.leaders());
        let b = moved(&base_bare, after_bare.leaders());
        most_keep = most_keep.max(k);
        most_bare = most_bare.max(b);
        sum_keep += k;
        sum_bare += b;
        keep.set(p, old.clone()).unwrap();
        keep.set_leader(p, base_keep[p as usize]).unwrap();
        bare.set(p, old).unwrap();
    }
    println!(
        "preferred leaders moved by one list's change: keeping present leaders at most {most_keep} \
         (sum {sum_keep}), without at most {most_bare} (sum {sum_bare})"
    );
    assert!(most_keep <= most_bare);
    assert!(sum_keep <= sum_bare);
}

#[test]
fn a_node_unheard_by_a_minority_moves_nothing_and_by_a_majority_moves_once() {
    let nodes: Vec<NodeId> = (1..=8).collect();
    let mut lists = ring_lists(&nodes, 64, 3);
    let base = settle(&mut lists, &Marks::new());
    // Node 4's link peers in the ring are 2, 3, 5 and 6.
    let x = 4;
    let mut minority = Marks::new();
    minority.insert(marks_of(2, 1, vec![x]));
    assert!(minority.down(&lists).is_empty());
    assert_eq!(
        preferred_leaders(CLUSTER, &lists, &minority).leaders(),
        &base[..]
    );

    let mut majority = Marks::new();
    for peer in [2, 3, 5] {
        majority.insert(marks_of(peer, 1, vec![x]));
    }
    assert_eq!(majority.down(&lists), vec![x]);
    let cut = preferred_leaders(CLUSTER, &lists, &majority)
        .leaders()
        .to_vec();
    assert_eq!(led(&cut).get(&x), None);
    let moved = base.iter().zip(&cut).filter(|(a, b)| a != b).count();
    let of_x = base.iter().filter(|&&l| l == Some(x)).count();
    println!("x down: {moved} preferred leaders moved, {of_x} of them x's");
    assert!(moved >= of_x);
    // Once moved they stay while the cut lasts.
    lists.set_leaders(&cut).unwrap();
    assert_eq!(
        preferred_leaders(CLUSTER, &lists, &majority).leaders(),
        &cut[..]
    );

    // On heal, x is raised to the floor once, and that answer stays.
    let healed = preferred_leaders(CLUSTER, &lists, &Marks::new());
    assert_eq!(healed.count(x), 8);
    lists.set_leaders(healed.leaders()).unwrap();
    assert_eq!(
        preferred_leaders(CLUSTER, &lists, &Marks::new()).leaders(),
        healed.leaders()
    );
}

#[test]
fn two_nodes_whose_tables_agree_after_a_view_change_name_the_same_leader() {
    let nodes: Vec<NodeId> = (1..=8).collect();
    let mut lists = ring_lists(&nodes, 64, 3);
    let leaders = settle(&mut lists, &Marks::new());
    let mut x_table = Table::new(64).unwrap();
    let mut y_table = Table::new(64).unwrap();
    for p in 0..64 {
        let e = entry(p, 0, 1, Some(1), leaders[p as usize], lists.members(p));
        x_table.merge(e.clone(), Source::Sent).unwrap();
        y_table.merge(e, Source::Sent).unwrap();
    }
    // Y computes while X leads partition 0.
    let p = 0;
    let x = leaders[0].unwrap();
    let y = *lists.members(p).iter().find(|&&n| n != x).unwrap();
    let early = preferred_leaders(CLUSTER, &Lists::from_table(&y_table), &Marks::new());
    assert_eq!(early.get(p), Some(x));
    // A view change makes Y the primary; both tables learn it, with other
    // entries in between at one of them.
    let changed = entry(p, 0, 1, Some(2), Some(y), lists.members(p));
    x_table
        .merge(
            entry(5, 0, 2, Some(1), leaders[5], lists.members(5)),
            Source::Sent,
        )
        .unwrap();
    x_table.merge(changed.clone(), Source::Sent).unwrap();
    y_table.write_own(changed.clone()).unwrap();
    y_table
        .merge(
            entry(5, 0, 2, Some(1), leaders[5], lists.members(5)),
            Source::Sent,
        )
        .unwrap();
    // Y does not act on the answer from before its lead.
    assert!(!early.may_act(y_table.get(p).unwrap(), &changed));
    let at_x = preferred_leaders(CLUSTER, &Lists::from_table(&x_table), &Marks::new());
    let at_y = preferred_leaders(CLUSTER, &Lists::from_table(&y_table), &Marks::new());
    assert_eq!(at_x.leaders(), at_y.leaders());
    assert!(at_y.may_act(y_table.get(p).unwrap(), &changed));
    // Whoever the answer names for the partition, it names it once: with
    // that leader in the table the answer is the same.
    let mut after = Lists::from_table(&y_table);
    after.set_leaders(at_y.leaders()).unwrap();
    assert_eq!(
        preferred_leaders(CLUSTER, &after, &Marks::new()).leaders(),
        at_y.leaders()
    );
}

#[test]
fn a_node_down_with_half_its_peers_is_marked_only_by_the_stale_fallback() {
    let nodes: Vec<NodeId> = (1..=8).collect();
    let lists = ring_lists(&nodes, 64, 3);
    let x = 4;
    // x goes down with peers 2 and 3. Their last lists still hear x; the
    // live peers 5 and 6 list x unheard: two of four, not more than half.
    let mut marks = Marks::new();
    marks.insert(marks_of(2, 1, vec![]));
    marks.insert(marks_of(3, 1, vec![]));
    marks.insert(marks_of(5, 2, vec![2, 3, x]));
    marks.insert(marks_of(6, 2, vec![x]));
    assert!(!marks.down(&lists).contains(&x));
    // Once the dead peers' counters have not risen for the stale setting,
    // they do not vote: both voters list x unheard.
    for stale in [2, 3, x] {
        marks.set_stale(stale);
    }
    assert!(marks.down(&lists).contains(&x));
    assert_eq!(preferred_leaders(CLUSTER, &lists, &marks).count(x), 0);
}

#[test]
fn a_new_node_is_raised_to_the_floor() {
    // P 8 on four nodes: the cap is 2 and each leads 2.
    let nodes: Vec<NodeId> = (1..=4).collect();
    let mut lists = ring_lists(&nodes, 8, 3);
    let before = settle(&mut lists, &Marks::new());
    assert!(led(&before).values().all(|&c| c == 2));
    // A fifth node takes a replica of two partitions it does not lead. With
    // k 5 the cap stays 2, every present leader is under it, and without
    // the floor the new node would lead none.
    for p in [0, 4] {
        let mut members = lists.members(p).to_vec();
        let last = members.len() - 1;
        members[last] = 5;
        lists.set(p, members).unwrap();
    }
    let answer = preferred_leaders(CLUSTER, &lists, &Marks::new());
    assert_eq!(answer.cap(), 2);
    assert_eq!(answer.floor(), 1);
    assert_eq!(answer.count(5), 1);
    assert!(answer.short().is_empty());
    for node in 1..=5 {
        assert!((1..=2).contains(&answer.count(node)), "node {node}");
    }
}

#[test]
fn a_primary_does_not_act_on_an_answer_older_than_its_slot() {
    let mut table = Table::new(4).unwrap();
    for p in 0..4 {
        table
            .merge(entry(p, 0, 1, None, Some(1), &[1, 2, 3]), Source::Formation)
            .unwrap();
    }
    let old = preferred_leaders(CLUSTER, &Lists::from_table(&table), &Marks::new());
    let own = entry(2, 0, 1, Some(1), Some(2), &[1, 2, 3]);
    table.write_own(own.clone()).unwrap();
    let slot = table.get(2).unwrap();
    assert!(old.version() < slot.version());
    assert!(!old.may_act(slot, &own));
    let new = preferred_leaders(CLUSTER, &Lists::from_table(&table), &Marks::new());
    assert_eq!(new.version(), table.version());
    assert!(new.may_act(slot, &own));
    // A slot that does not hold the primary's own entry: no action.
    table
        .merge(entry(2, 0, 9, None, Some(7), &[7, 8, 9]), Source::Sent)
        .unwrap();
    let newest = preferred_leaders(CLUSTER, &Lists::from_table(&table), &Marks::new());
    assert!(!newest.may_act(table.get(2).unwrap(), &own));
}

#[test]
fn the_cap_rises_to_the_least_feasible_when_lists_are_uneven() {
    let mut lists = Lists::new(vec![
        vec![1],
        vec![1],
        vec![1],
        vec![1],
        vec![1],
        vec![1, 2],
        vec![],
    ])
    .unwrap();
    lists.set_leader(5, Some(1)).unwrap();
    let answer = preferred_leaders(CLUSTER, &lists, &Marks::new());
    assert_eq!(answer.cap(), 5);
    assert_eq!(answer.count(1), 5);
    assert_eq!(answer.count(2), 1);
    assert_eq!(answer.get(6), None, "a partition with no list");
    assert_eq!(answer.floor(), 3);
    assert_eq!(answer.short(), &[2]);
    // A partition whose members are all ineligible has no preferred leader.
    let mut marks = Marks::new();
    marks.insert(NodeEntry::new(1, 1, 0, true, true, vec![]).unwrap());
    let drained = preferred_leaders(CLUSTER, &lists, &marks);
    assert_eq!(drained.get(0), None);
    assert_eq!(drained.get(5), Some(2));
    assert_eq!(drained.eligible(), &[2]);
}

/// Whether each of `cands`' partitions can have a leader among its
/// candidates with none leading more than `cap`: augmenting paths, depth
/// first, kept apart from the code under test.
fn feasible(cands: &[Vec<usize>], k: usize, cap: usize) -> bool {
    fn place(
        p: usize,
        cands: &[Vec<usize>],
        cap: usize,
        load: &mut [Vec<usize>],
        seen: &mut [bool],
    ) -> bool {
        for &n in &cands[p] {
            if seen[n] {
                continue;
            }
            seen[n] = true;
            if load[n].len() < cap {
                load[n].push(p);
                return true;
            }
            let mut at = 0;
            while at < load[n].len() {
                let q = load[n][at];
                if place(q, cands, cap, load, seen) {
                    load[n][at] = p;
                    return true;
                }
                at += 1;
            }
        }
        false
    }
    let mut load = vec![Vec::new(); k];
    (0..cands.len()).all(|p| place(p, cands, cap, &mut load, &mut vec![false; k]))
}

#[test]
fn preferred_leaders_fed_back_once_come_back_the_same_on_random_uneven_lists() {
    let mut rng = Rng(0x7a27_0007);
    let (mut raised, mut short, mut fingerprint) = (0, 0, Vec::new());
    for case in 0..300 {
        let n = 4 + rng.below(9) as NodeId;
        let partitions = 6 + rng.below(43) as u32;
        // Lists of one to four nodes, drawn towards the low nodes.
        let mut lists = Vec::new();
        for _ in 0..partitions {
            let len = (1 + rng.below(4) as usize).min(n as usize);
            let mut list: Vec<NodeId> = Vec::new();
            while list.len() < len {
                let u = rng.below(1_000) as f64 / 1_000.0;
                let node = 1 + (f64::from(n) * u * u) as NodeId;
                if !list.contains(&node) {
                    list.push(node);
                }
            }
            lists.push(list);
        }
        let mut lists = Lists::new(lists).unwrap();
        for p in 0..partitions {
            if rng.below(2) == 0 {
                let leader = rng.pick(lists.members(p));
                lists.set_leader(p, Some(leader)).unwrap();
            }
        }
        // Some nodes draining, some behind.
        let mut marks = Marks::new();
        for node in 1..=n {
            let draining = rng.below(8) == 0;
            let behind = rng.below(10) == 0;
            if draining || behind {
                marks.insert(NodeEntry::new(node, 1, 0, draining, !behind, vec![]).unwrap());
            }
        }
        let first = preferred_leaders(CLUSTER, &lists, &marks);
        let mut fed = lists.clone();
        fed.set_leaders(first.leaders()).unwrap();
        let again = preferred_leaders(CLUSTER, &fed, &marks);
        assert_eq!(again.leaders(), first.leaders(), "case {case}");
        assert_eq!(again.cap(), first.cap(), "case {case}");
        assert_eq!(again.short(), first.short(), "case {case}");

        // The cap is the least the lists allow.
        let eligible = first.eligible();
        let cands: Vec<Vec<usize>> = (0..partitions)
            .map(|p| {
                lists
                    .members(p)
                    .iter()
                    .filter_map(|m| eligible.binary_search(m).ok())
                    .collect::<Vec<usize>>()
            })
            .filter(|c| !c.is_empty())
            .collect();
        let k = eligible.len();
        if k > 0 && !cands.is_empty() {
            let base = cands.len().div_ceil(k);
            let least = (base..=cands.len())
                .find(|&cap| feasible(&cands, k, cap))
                .unwrap();
            assert_eq!(first.cap() as usize, least, "case {case}");
            if least > base {
                raised += 1;
            }
        }
        if !first.short().is_empty() {
            short += 1;
        }
        for p in 0..partitions {
            let leader = first.get(p);
            fingerprint.extend_from_slice(&leader.unwrap_or(u16::MAX).to_le_bytes());
            if let Some(l) = leader {
                assert!(eligible.contains(&l) && lists.members(p).contains(&l));
            }
        }
        fingerprint.extend_from_slice(&first.cap().to_le_bytes());
    }
    println!(
        "300 cases: the cap raised in {raised}, nodes left short in {short}; \
         the answers' fingerprint {:016x}",
        fnv1a64(&fingerprint)
    );
    assert!(raised >= 10, "{raised} cases raised the cap");
    assert!(short >= 10, "{short} cases left nodes short");
}

#[test]
fn preferred_leaders_on_spread_skewed_and_crowded_fleets_stay_within_their_stated_work() {
    // 16,384 partitions only when asked: the tests build without
    // optimisation, and the crowded fleets take long there.
    let sizes: &[u32] = if std::env::var_os("ZR_PLACEMENT_LARGE").is_some() {
        &[4_096, 16_384]
    } else {
        &[4_096]
    };
    let nodes: Vec<NodeId> = (1..=64).collect();
    for &partitions in sizes {
        let fleets = [
            ("the ring", ring_lists(&nodes, partitions, 3)),
            ("the ring and eight added nodes", skewed(partitions)),
            ("grown round 3, one replica each", grown(partitions, 3, 1)),
            ("grown round 3, 64 replicas each", grown(partitions, 3, 64)),
            (
                "grown round 15, 32 replicas each",
                grown(partitions, 15, 32),
            ),
        ];
        for (name, lists) in fleets {
            let links: u64 = (0..partitions).map(|p| lists.members(p).len() as u64).sum();
            let started = Instant::now();
            let answer = preferred_leaders(CLUSTER, &lists, &Marks::new());
            let took = started.elapsed();
            let ceiling = 3 * u64::from(partitions) + answer.eligible().len() as u64;
            assert!(
                answer.searches() <= ceiling,
                "{name}, P {partitions}: {} searches, the ceiling {ceiling}",
                answer.searches()
            );
            let bound = 3 * links + answer.searches() * links;
            assert!(
                answer.steps() <= bound,
                "{name}, P {partitions}: {} steps, the bound {bound}",
                answer.steps()
            );
            for p in 0..partitions {
                let leader = answer.get(p).unwrap();
                assert!(lists.members(p).contains(&leader));
                assert!(answer.count(leader) <= answer.cap());
            }
            println!(
                "preferred_leaders, {name}, P {partitions}: {} steps, {:.1} for each link, \
                 {} searches, the cap {}, in {took:?}",
                answer.steps(),
                answer.steps() as f64 / links as f64,
                answer.searches(),
                answer.cap()
            );
        }
    }
}

#[test]
fn preferred_leaders_raise_the_cap_to_what_the_full_nodes_must_carry_in_one_step() {
    // 4,096 partitions on nodes 1 to 3, but 61 new nodes each in place of
    // node 3 in one partition: the other 4,035 partitions can be led only by
    // nodes 1 to 3, so the cap is 1,345, far above ceil(4,096 / 64) = 64.
    // Raised by one at a time, it would take a failed search through the
    // three nodes' partitions for each of some 1,300 raises, each longer
    // than the last.
    let lists = grown(4_096, 3, 1);
    let links = 4_096 * 3;
    let answer = preferred_leaders(CLUSTER, &lists, &Marks::new());
    let mut fingerprint = Vec::new();
    for p in 0..4_096 {
        fingerprint.extend_from_slice(&answer.get(p).unwrap().to_le_bytes());
    }
    println!(
        "a fleet grown round 3 at P 4096: {} steps, {} searches, the cap {}; \
         the answers' fingerprint {:016x}",
        answer.steps(),
        answer.searches(),
        answer.cap(),
        fnv1a64(&fingerprint)
    );
    assert_eq!(answer.cap(), 1_345);
    assert_eq!(answer.short().len(), 61);
    assert!(
        answer.steps() <= 32 * links,
        "{} steps, {} for each link",
        answer.steps(),
        answer.steps() / links
    );
}

#[test]
fn preferred_leaders_at_4096_partitions_and_64_nodes_stays_within_its_stated_work() {
    let nodes: Vec<NodeId> = (1..=64).collect();
    let marks = Marks::new();
    let ring_input = ring_lists(&nodes, 4_096, 3);
    let links = 4_096 * 3;
    let started = Instant::now();
    let answer = preferred_leaders(CLUSTER, &ring_input, &marks);
    let ring_time = started.elapsed();
    let ring_steps = answer.steps();
    assert_eq!(answer.searches(), 0);
    assert!(ring_steps <= 3 * links, "{ring_steps} steps");

    // A skewed input: eight nodes added to the ring's 64, each a member of
    // 20 partitions; every present leader on the ring's first node. The cap
    // sheds, the rendezvous places, and the floor pass searches.
    let mut skewed = ring_lists(&nodes, 4_096, 3);
    let mut rng = Rng(4_096);
    for extra in 65..=72 {
        for _ in 0..20 {
            let p = rng.below(4_096) as u32;
            let mut members = skewed.members(p).to_vec();
            if members.contains(&extra) {
                continue;
            }
            let last = members.len() - 1;
            members[last] = extra;
            skewed.set(p, members).unwrap();
        }
    }
    let started = Instant::now();
    let answer = preferred_leaders(CLUSTER, &skewed, &marks);
    let skewed_time = started.elapsed();
    let bound = 3 * links + answer.searches() * links;
    assert!(answer.searches() > 0);
    // Each of at most two runs of passes 1 to 3 searches once for each
    // partition at most; the floor pass once for each raise, at most P', and
    // once for each node it leaves short.
    let live = 4_096;
    let ceiling = 3 * live + answer.eligible().len() as u64;
    assert!(
        answer.searches() <= ceiling,
        "{} searches, the ceiling {ceiling}",
        answer.searches()
    );
    assert!(
        answer.steps() <= bound,
        "{} steps, the bound {bound}",
        answer.steps()
    );
    for node in 1..=72 {
        assert!(answer.count(node) <= answer.cap());
    }
    println!(
        "preferred_leaders at P 4096, R 3: 64 nodes from the ring {ring_steps} steps in \
         {ring_time:?}; 72 nodes skewed {} steps, {} searches, in {skewed_time:?}",
        answer.steps(),
        answer.searches()
    );
}

#[test]
fn a_merge_stores_once_for_each_entry_it_adopts() {
    let mut rng = Rng(8);
    let partitions = 4_096u32;
    let pool: Vec<Entry> = (0..20_000)
        .map(|_| {
            let p = rng.below(u64::from(partitions)) as u32;
            entry(
                p,
                rng.below(3),
                rng.below(50),
                Some(rng.below(9)),
                Some(1),
                &[1, 2, 3],
            )
        })
        .collect();
    let mut table = Table::new(partitions).unwrap();
    let started = Instant::now();
    let mut adopted = 0;
    for e in &pool {
        if table.merge(e.clone(), Source::Sent).unwrap() == Merged::Adopted {
            adopted += 1;
        }
    }
    let elapsed = started.elapsed();
    println!(
        "{} merges ({adopted} adopted) in {elapsed:?}: {:?} a merge, its clone included",
        pool.len(),
        elapsed / pool.len() as u32
    );
    assert!(adopted >= partitions as usize / 2);
    // Each entry taken is one store, and raises the version by one; an entry
    // kept stores nothing.
    assert_eq!(table.version(), adopted as u64);
}

// The planner.

/// Lists of three drawn so that each shares a node with an earlier one, with
/// node numbers drawn by `draw`.
fn connected_lists(
    rng: &mut Rng,
    n: NodeId,
    partitions: u32,
    draw: &dyn Fn(&mut Rng) -> NodeId,
) -> Vec<Vec<NodeId>> {
    let mut seen: Vec<NodeId> = Vec::new();
    let mut lists = Vec::new();
    for _ in 0..partitions {
        let mut list = Vec::new();
        if !seen.is_empty() {
            list.push(rng.pick(&seen));
        }
        while list.len() < 3 {
            let node = draw(rng) % n;
            if !list.contains(&node) {
                list.push(node);
            }
        }
        for &node in &list {
            if !seen.contains(&node) {
                seen.push(node);
            }
        }
        lists.push(list);
    }
    lists
}

#[test]
fn the_planner_evens_replicas_and_leaders_and_never_cuts_the_graph() {
    let mut rng = Rng(18);
    let (mut cases, mut stops, mut floor_misses) = (0, 0, 0);
    for case in 0..150 {
        let n = 3 + rng.below(30) as NodeId;
        let partitions = 1 + rng.below(512) as u32;
        let nodes: Vec<NodeId> = (0..n).collect();
        let (lists, fleet) = match case % 3 {
            0 => (ring(&nodes, partitions, 3).unwrap(), nodes.clone()),
            1 => {
                let uniform = |r: &mut Rng| r.below(1 << 16) as NodeId;
                (
                    connected_lists(&mut rng, n, partitions, &uniform),
                    nodes.clone(),
                )
            }
            _ => {
                let low = |r: &mut Rng| {
                    let u = r.below(1 << 8);
                    ((u * u) >> 8) as NodeId
                };
                let mut fleet = nodes.clone();
                fleet.push(n);
                (connected_lists(&mut rng, n, partitions, &low), fleet)
            }
        };
        assert!(connected(&lists));
        let mut input = Lists::new(lists.clone()).unwrap();
        for (p, list) in lists.iter().enumerate() {
            input.set_leader(p as u32, Some(list[0])).unwrap();
        }
        let planned = plan(CLUSTER, &input, &fleet, &[], &Marks::new()).unwrap();
        cases += 1;
        // Replay the moves: each is from a member to a node that is not one,
        // and every graph on the way is connected.
        let mut now = lists.clone();
        for m in planned.moves() {
            let list = &mut now[m.partition as usize];
            let at = list.iter().position(|&x| x == m.from).unwrap();
            assert!(!list.contains(&m.to));
            list[at] = m.to;
            assert!(connected(&now), "case {case}: cut by {m:?}");
        }
        assert_eq!(now, lists_vec(planned.lists()));
        let k = fleet.len() as u32;
        let total = 3 * partitions;
        if planned.stop().is_some() {
            stops += 1;
            continue;
        }
        let counts = held(&now);
        for node in &fleet {
            let c = counts.get(node).copied().unwrap_or(0);
            assert!(
                c >= total / k && c <= total.div_ceil(k),
                "case {case}: node {node} holds {c}"
            );
        }
        let leaders = planned.leaders();
        assert_eq!(leaders.cap(), partitions.div_ceil(k));
        for node in &fleet {
            let c = leaders.count(*node);
            assert!(c <= leaders.cap());
            if c < partitions / k {
                assert!(leaders.short().contains(node));
                floor_misses += 1;
            }
        }
    }
    println!("{cases} plans, {stops} stopped, {floor_misses} nodes below the floor");
}

#[test]
fn the_planner_empties_a_node_given_without() {
    let nodes: Vec<NodeId> = (1..=6).collect();
    let input = ring_lists(&nodes, 60, 3);
    let planned = plan(CLUSTER, &input, &nodes, &[2], &Marks::new()).unwrap();
    assert!(planned.stop().is_none());
    let moves = planned.moves();
    let off = held(&lists_vec(&input))[&2] as usize;
    assert!(moves[..off].iter().all(|m| m.from == 2));
    let after = held(&lists_vec(planned.lists()));
    assert_eq!(after.get(&2), None);
    assert!(after.values().all(|&c| c == 36));
    assert_eq!(planned.leaders().count(2), 0);
    assert!(planned.leaders().count(1) == 12);

    // Fewer eligible nodes than the longest list is refused.
    let three = ring_lists(&[1, 2, 3], 6, 3);
    assert!(plan(CLUSTER, &three, &[1, 2, 3], &[3], &Marks::new()).is_err());
    // A stop says where it stood: node 2 holds two and node 4 none, and
    // either move from 2 to 4 would cut 1 from 3.
    let chain = Lists::new(vec![vec![1, 2], vec![2, 3]]).unwrap();
    let stopped = plan(CLUSTER, &chain, &[1, 2, 3, 4], &[], &Marks::new()).unwrap();
    assert!(stopped.moves().is_empty());
    assert!(matches!(
        stopped.stop(),
        Some(PlanStop::Uneven { node: 2, .. })
    ));
}

#[test]
fn a_plan_with_no_node_left_to_place_on_stops_and_does_not_panic() {
    let empty = Lists::new(vec![vec![], vec![]]).unwrap();
    let none = Lists::new(vec![]).unwrap();
    let cases: [(&Lists, &[NodeId], &[NodeId]); 4] = [
        (&empty, &[], &[]),
        (&empty, &[1], &[1]),
        (&empty, &[1, 2], &[2, 1]),
        (&none, &[], &[]),
    ];
    for (lists, fleet, without) in cases {
        let stopped = plan(CLUSTER, lists, fleet, without, &Marks::new()).unwrap();
        assert!(stopped.moves().is_empty(), "{fleet:?} without {without:?}");
        assert_eq!(
            stopped.stop(),
            Some(&PlanStop::NoNodes),
            "{fleet:?} without {without:?}"
        );
        assert_eq!(stopped.lists().partitions(), lists.partitions());
    }
    // One node left: empty lists need nothing.
    let fine = plan(CLUSTER, &empty, &[1, 2], &[2], &Marks::new()).unwrap();
    assert!(fine.moves().is_empty());
    assert_eq!(fine.stop(), None);
}

#[test]
fn the_planner_places_no_replica_on_a_node_that_is_down_or_draining() {
    // Node 4 holds nothing: unmarked, the evening fills it.
    let lists = Lists::new(vec![vec![1, 2], vec![1, 2], vec![1, 3], vec![2, 3]]).unwrap();
    let open = plan(CLUSTER, &lists, &[1, 2, 3, 4], &[], &Marks::new()).unwrap();
    assert!(open.moves().iter().any(|m| m.to == 4));
    // Draining, it is left be.
    let mut draining = Marks::new();
    draining.insert(NodeEntry::new(4, 1, 0, true, true, vec![]).unwrap());
    let planned = plan(CLUSTER, &lists, &[1, 2, 3, 4], &[], &draining).unwrap();
    assert!(planned.moves().is_empty(), "{:?}", planned.moves());
    assert_eq!(planned.stop(), None);
    // Nor does a replica emptied off a node go to one draining: the plan
    // stops instead.
    let one = Lists::new(vec![vec![1, 2]]).unwrap();
    let mut three = Marks::new();
    three.insert(NodeEntry::new(3, 1, 0, true, true, vec![]).unwrap());
    let stopped = plan(CLUSTER, &one, &[1, 2, 3], &[1], &three).unwrap();
    assert!(stopped.moves().is_empty());
    assert_eq!(
        stopped.stop(),
        Some(&PlanStop::Without {
            partition: 0,
            node: 1
        })
    );
    // Node 3 holds one replica and is down, by node 1's vote: the evening
    // gives it nothing.
    let lists = Lists::new(vec![vec![1, 2], vec![1, 2], vec![1, 2], vec![1, 3]]).unwrap();
    let open = plan(CLUSTER, &lists, &[1, 2, 3], &[], &Marks::new()).unwrap();
    assert!(open.moves().iter().any(|m| m.to == 3));
    let mut down = Marks::new();
    down.insert(marks_of(1, 1, vec![3]));
    assert_eq!(down.down(&lists), vec![3]);
    let planned = plan(CLUSTER, &lists, &[1, 2, 3], &[], &down).unwrap();
    assert!(planned.moves().is_empty(), "{:?}", planned.moves());
    assert_eq!(planned.stop(), None);
    // A fleet of three with one node down is not refused.
    let full = Lists::new(vec![vec![1, 2, 3], vec![2, 3, 1]]).unwrap();
    let mut down = Marks::new();
    down.insert(marks_of(1, 1, vec![3]));
    down.insert(marks_of(2, 1, vec![3]));
    assert_eq!(down.down(&full), vec![3]);
    let planned = plan(CLUSTER, &full, &[1, 2, 3], &[], &down).unwrap();
    assert!(planned.moves().is_empty());
    assert_eq!(planned.stop(), None);
}

/// The parts of the sharing graph of `lists`.
fn parts(lists: &[Vec<NodeId>]) -> usize {
    let mut parent: BTreeMap<NodeId, NodeId> = BTreeMap::new();
    fn find(parent: &BTreeMap<NodeId, NodeId>, mut x: NodeId) -> NodeId {
        while parent[&x] != x {
            x = parent[&x];
        }
        x
    }
    for list in lists {
        for &n in list {
            parent.entry(n).or_insert(n);
        }
        for pair in list.windows(2) {
            let a = find(&parent, pair[0]);
            let b = find(&parent, pair[1]);
            if a != b {
                parent.insert(a, b);
            }
        }
    }
    let roots: BTreeSet<NodeId> = parent.keys().map(|&n| find(&parent, n)).collect();
    roots.len()
}

#[test]
fn on_a_graph_already_in_parts_no_planned_move_adds_a_part() {
    let mut rng = Rng(0x7a27_0006);
    for case in 0..20 {
        // Two islands, each uneven, and two empty nodes.
        let mut lists = Vec::new();
        for _ in 0..12 {
            let island: [NodeId; 3] = if rng.below(2) == 0 {
                [1, 2, 3]
            } else {
                [4, 5, 6]
            };
            let mut list = island.to_vec();
            rng.shuffle(&mut list);
            list.truncate(2);
            lists.push(list);
        }
        let before = parts(&lists);
        let planned = plan(
            CLUSTER,
            &Lists::new(lists.clone()).unwrap(),
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &[],
            &Marks::new(),
        )
        .unwrap();
        let mut now = lists.clone();
        for m in planned.moves() {
            let list = &mut now[m.partition as usize];
            let at = list.iter().position(|&n| n == m.from).unwrap();
            list[at] = m.to;
            assert!(parts(&now) <= before, "case {case}: {lists:?}");
        }
        assert_eq!(now, lists_vec(planned.lists()), "case {case}");
    }
}

#[test]
fn a_replica_that_can_leave_only_by_cutting_the_graph_stops_the_plan() {
    let lists = Lists::new(vec![vec![1, 2], vec![2]]).unwrap();
    let stopped = plan(CLUSTER, &lists, &[1, 2, 3], &[2], &Marks::new()).unwrap();
    assert!(stopped.moves().is_empty());
    assert_eq!(
        stopped.stop(),
        Some(&PlanStop::Without {
            partition: 0,
            node: 2
        })
    );
    assert_eq!(lists_vec(stopped.lists()), vec![vec![1, 2], vec![2]]);
}

// A move's steps.

const FROM: NodeId = 1;
const TO: NodeId = 4;

fn the_move() -> MoveStep {
    MoveStep::new(7, FROM, 10, TO)
}

fn ours() -> Learner {
    Learner::new(40, Some((FROM, 10)))
}

fn own_change() -> Change {
    Change::Replace {
        from: (FROM, 10),
        to: (TO, 40),
    }
}

/// `members` before the move: [1, 2, 3], led by 2 with durable view quorum.
fn before() -> MemberState {
    let mut s = MemberState::default();
    s.members = vec![(1, 10), (2, 20), (3, 30)];
    s.leader = Some(2);
    s.view_durable = vec![1, 2, 3];
    s
}

/// `members` with this move's learner caught up and its views live.
fn ready() -> MemberState {
    let mut s = before();
    s.learner = Some(ours());
    s.caught_up = true;
    s.views_live = true;
    s
}

#[test]
fn a_move_steps_through_every_state_of_members() {
    let m = the_move();
    let with = |f: &dyn Fn(&mut MemberState)| {
        let mut s = before();
        f(&mut s);
        s
    };
    let rows: Vec<(&str, MemberState, Step)> = vec![
        ("no change, no learner", before(), Step::Join),
        (
            "no change, from leading, no learner",
            with(&|s| s.leader = Some(FROM)),
            Step::Join,
        ),
        (
            "this move's learner, behind",
            with(&|s| s.learner = Some(ours())),
            Step::CatchUp,
        ),
        (
            "this move's learner, behind, from leading",
            with(&|s| {
                s.learner = Some(ours());
                s.leader = Some(FROM);
            }),
            Step::CatchUp,
        ),
        (
            "caught up, views not live",
            with(&|s| {
                s.learner = Some(ours());
                s.caught_up = true;
            }),
            Step::ViewsAndSinks,
        ),
        ("ready, another node leads", ready(), Step::Register),
        (
            "ready, from leads",
            {
                let mut s = ready();
                s.leader = Some(FROM);
                s
            },
            Step::Transfer,
        ),
        (
            "ready, no leader known",
            {
                let mut s = ready();
                s.leader = None;
                s
            },
            Step::Wait(Wait::Leader),
        ),
        (
            "this move's change, before the hand-out",
            {
                let mut s = ready();
                s.change = Some(own_change());
                s
            },
            Step::Commit,
        ),
        (
            "this move's change, from leading",
            {
                let mut s = ready();
                s.change = Some(own_change());
                s.leader = Some(FROM);
                s
            },
            Step::Commit,
        ),
        (
            "this move's change, after the hand-out",
            {
                let mut s = ready();
                s.change = Some(own_change());
                s.handed_out = true;
                s
            },
            Step::Commit,
        ),
        (
            "committed, not yet durable at a majority",
            {
                let mut s = MemberState::default();
                s.members = vec![(4, 40), (2, 20), (3, 30)];
                s.leader = Some(2);
                s.durable = vec![2];
                s
            },
            Step::Commit,
        ),
        (
            "committed and durable at a majority",
            {
                let mut s = MemberState::default();
                s.members = vec![(4, 40), (2, 20), (3, 30)];
                s.leader = Some(2);
                s.durable = vec![4, 2];
                s
            },
            Step::Forget,
        ),
        (
            "committed, durable, forgotten",
            {
                let mut s = MemberState::default();
                s.members = vec![(4, 40), (2, 20), (3, 30)];
                s.durable = vec![4, 2, 3];
                s.forgotten = true;
                s
            },
            Step::Done,
        ),
        (
            "another move's change to another target, before the join",
            with(&|s| {
                s.change = Some(Change::Replace {
                    from: (3, 30),
                    to: (5, 50),
                })
            }),
            Step::Stop(Stop::OtherChange(Change::Replace {
                from: (3, 30),
                to: (5, 50),
            })),
        ),
        (
            "another move's change to another target, this move's learner ready",
            {
                let mut s = ready();
                s.change = Some(Change::Replace {
                    from: (3, 30),
                    to: (5, 50),
                });
                s
            },
            Step::Wait(Wait::OtherChange(Change::Replace {
                from: (3, 30),
                to: (5, 50),
            })),
        ),
        (
            "another move's change to the same target, another stint",
            {
                let mut s = ready();
                s.change = Some(Change::Replace {
                    from: (2, 20),
                    to: (TO, 41),
                });
                s
            },
            Step::Wait(Wait::OtherChange(Change::Replace {
                from: (2, 20),
                to: (TO, 41),
            })),
        ),
        (
            "an add registered, this move's learner ready, from leading",
            {
                let mut s = ready();
                s.change = Some(Change::Add { node: 6, stint: 60 });
                s.leader = Some(FROM);
                s
            },
            Step::Wait(Wait::OtherChange(Change::Add { node: 6, stint: 60 })),
        ),
        (
            "another move's learner at the target",
            with(&|s| s.learner = Some(Learner::new(40, Some((2, 20))))),
            Step::Stop(Stop::OtherLearner(Learner::new(40, Some((2, 20))))),
        ),
        (
            "a learner of an add at the target",
            with(&|s| s.learner = Some(Learner::new(40, None))),
            Step::Stop(Stop::OtherLearner(Learner::new(40, None))),
        ),
        (
            "from is not a member",
            {
                let mut s = before();
                s.members = vec![(2, 20), (3, 30), (5, 50)];
                s
            },
            Step::Stop(Stop::FromNotMember),
        ),
        (
            "from is a member of another stint",
            {
                let mut s = before();
                s.members = vec![(1, 11), (2, 20), (3, 30)];
                s
            },
            Step::Stop(Stop::FromNotMember),
        ),
        (
            "the target is already a member",
            {
                let mut s = before();
                s.members = vec![(1, 10), (2, 20), (4, 44)];
                s
            },
            Step::Stop(Stop::ToMember),
        ),
        (
            "a partition of one member",
            {
                let mut s = before();
                s.members = vec![(1, 10)];
                s.leader = Some(1);
                s
            },
            Step::Stop(Stop::SingleMember),
        ),
        (
            "the move would cut the sharing graph",
            with(&|s| s.cuts_graph = true),
            Step::Stop(Stop::Cut),
        ),
    ];
    for (what, state, step) in rows {
        assert_eq!(m.next(&state), step, "{what}");
    }
    // With --yes, the cut does not stop the move; with --keep, nothing is
    // forgotten.
    assert_eq!(
        m.clone()
            .with_yes(true)
            .next(&with(&|s| s.cuts_graph = true)),
        Step::Join
    );
    let mut committed = MemberState::default();
    committed.members = vec![(4, 40), (2, 20), (3, 30)];
    committed.durable = vec![4, 2];
    assert_eq!(m.clone().with_keep(true).next(&committed), Step::Done);
    // Committed to another stint of the target: not this move.
    let other = the_move().with_to_stint(41);
    assert_eq!(other.next(&committed), Step::Stop(Stop::FromNotMember));
}

#[test]
fn a_move_names_its_change_by_both_ends_and_their_stints() {
    let m = the_move().with_to_stint(40);
    let s = ready();
    assert!(m.owns(&own_change(), &s));
    let others = [
        Change::Replace {
            from: (FROM, 11),
            to: (TO, 40),
        },
        Change::Replace {
            from: (FROM, 10),
            to: (TO, 41),
        },
        Change::Replace {
            from: (2, 20),
            to: (TO, 40),
        },
        Change::Add {
            node: TO,
            stint: 40,
        },
        Change::Remove {
            node: FROM,
            stint: 10,
        },
    ];
    for c in &others {
        assert!(!m.owns(c, &s), "{c:?}");
    }
    // Before the join answers, the stint comes from the learner whose
    // record names this move.
    assert!(the_move().owns(&own_change(), &s));
    assert!(!the_move().owns(&own_change(), &before()));
    // A learner of this move's record with another stint than the one the
    // join answered: join again, which answers the stint it has.
    let mut again = ready();
    again.learner = Some(Learner::new(41, Some((FROM, 10))));
    assert_eq!(m.next(&again), Step::Join);
}

#[test]
fn a_lost_registration_is_made_again_through_the_transfer_when_from_leads() {
    let m = the_move();
    let mut s = ready();
    s.change = Some(own_change());
    assert_eq!(m.next(&s), Step::Commit);
    // A view change loses the registration, held only in memory.
    s.change = None;
    assert_eq!(m.next(&s), Step::Register);
    s.leader = Some(FROM);
    assert_eq!(m.next(&s), Step::Transfer);
    // The primary refused the registration: another change raced past.
    s.leader = Some(3);
    s.change = Some(Change::Remove { node: 2, stint: 20 });
    assert!(matches!(m.next(&s), Step::Wait(Wait::OtherChange(_))));
    // After waiting past --timeout, the move drops its own learner unless
    // told to keep it.
    assert_eq!(m.give_up(&s), Step::DropLearner);
    assert_eq!(
        m.clone().with_keep_learner(true).give_up(&s),
        Step::Stop(Stop::TimedOut)
    );
}

#[test]
fn a_cancel_drops_only_this_moves_change_and_nothing_after_a_refused_drop() {
    let m = the_move();
    let mut s = ready();
    s.change = Some(own_change());
    assert_eq!(m.cancel(&s, false), Step::DropChange);
    assert_eq!(m.cancel(&s, true), Step::Stop(Stop::ChangeDropRefused));
    s.handed_out = true;
    assert_eq!(m.cancel(&s, false), Step::Stop(Stop::Committed));
    // Its change dropped, it drops its own learner.
    let s = ready();
    assert_eq!(m.cancel(&s, false), Step::DropLearner);
    // Another's change is never dropped; this move's learner still is.
    let mut s = ready();
    s.change = Some(Change::Replace {
        from: (3, 30),
        to: (5, 50),
    });
    assert_eq!(m.cancel(&s, false), Step::DropLearner);
    // Another move's learner is not this move's to drop.
    let mut s = before();
    s.learner = Some(Learner::new(40, Some((2, 20))));
    assert_eq!(m.cancel(&s, false), Step::Done);
    assert_eq!(m.cancel(&before(), false), Step::Done);
    let mut committed = MemberState::default();
    committed.members = vec![(4, 40), (2, 20), (3, 30)];
    assert_eq!(
        m.clone().with_to_stint(40).cancel(&committed, false),
        Step::Stop(Stop::Committed)
    );
    // While `from` is still a member and no leader is known, cancel waits for
    // a leader instead of dropping a learner whose handed-out entry may still
    // survive a view change.
    let mut no_leader = ready();
    no_leader.leader = None;
    assert_eq!(m.cancel(&no_leader, false), Step::Wait(Wait::Leader));
    // While the leader is settling (crossing/adopting or loading an inherited
    // open entry from disk), cancel and next both wait for the leader.
    let mut settling = ready();
    settling.leader_settling = true;
    assert_eq!(m.cancel(&settling, false), Step::Wait(Wait::Leader));
    assert_eq!(m.next(&settling), Step::Wait(Wait::Leader));
    // While fewer than a majority of `members` have durably anchored the
    // leader's view (counting only distinct current members), cancel waits and
    // give_up refuses to drop the learner.
    for weak in [vec![], vec![2], vec![2, 2], vec![2, 9]] {
        let mut s = ready();
        s.view_durable = weak.clone();
        assert_eq!(
            m.cancel(&s, false),
            Step::Wait(Wait::Leader),
            "cancel with weak view_durable={weak:?}"
        );
        s.change = Some(Change::Replace {
            from: (3, 30),
            to: (5, 50),
        });
        assert_eq!(
            m.give_up(&s),
            Step::Stop(Stop::TimedOut),
            "give_up with weak view_durable={weak:?}"
        );
    }
    // Once a majority (2 of 3) has durably anchored the leader's view, cancel
    // and give_up may drop the learner.
    let mut majority = ready();
    majority.view_durable = vec![2, 3];
    assert_eq!(m.cancel(&majority, false), Step::DropLearner);
    majority.change = Some(Change::Replace {
        from: (3, 30),
        to: (5, 50),
    });
    assert_eq!(m.give_up(&majority), Step::DropLearner);
    // Once `from` has left by another change, this move can never commit, so
    // dropping its learner needs neither a settled leader nor view quorum.
    let mut gone_no_leader = ready();
    gone_no_leader.members = vec![(2, 20), (3, 30), (5, 50)];
    gone_no_leader.leader = None;
    gone_no_leader.leader_settling = true;
    gone_no_leader.view_durable = vec![];
    assert_eq!(m.cancel(&gone_no_leader, false), Step::DropLearner);
}

#[test]
fn a_join_is_refused_while_a_learner_of_another_move_is_present() {
    let record = Some((FROM, 10));
    assert_eq!(join(None, record, 0, 2), JoinAnswer::Join);
    assert_eq!(join(None, record, 2, 2), JoinAnswer::Overloaded);
    let same = Learner::new(40, record);
    assert_eq!(join(Some(&same), record, 2, 2), JoinAnswer::Has(40));
    let other = Learner::new(40, Some((2, 20)));
    assert_eq!(join(Some(&other), record, 1, 2), JoinAnswer::Refused(other));
    let added = Learner::new(40, None);
    assert_eq!(join(Some(&added), record, 1, 2), JoinAnswer::Refused(added));
    // An add's join meets an add's learner: the same record, no move.
    assert_eq!(join(Some(&added), None, 1, 2), JoinAnswer::Has(40));
}

#[test]
fn a_move_past_its_time_limit_drops_its_learner_only_while_it_waits_for_another_change() {
    let m = the_move();
    let other = Change::Replace {
        from: (3, 30),
        to: (5, 50),
    };
    let behind = {
        let mut s = before();
        s.learner = Some(ours());
        s
    };
    let building = {
        let mut s = behind.clone();
        s.caught_up = true;
        s
    };
    let registered = {
        let mut s = ready();
        s.change = Some(own_change());
        s
    };
    let handed_out = {
        let mut s = registered.clone();
        s.handed_out = true;
        s
    };
    let committed = {
        let mut s = MemberState::default();
        s.members = vec![(4, 40), (2, 20), (3, 30)];
        s.leader = Some(2);
        s
    };
    let no_leader = {
        let mut s = ready();
        s.leader = None;
        s
    };
    let waiting = {
        let mut s = ready();
        s.change = Some(other);
        s
    };
    let waiting_to_transfer = {
        let mut s = waiting.clone();
        s.leader = Some(FROM);
        s
    };
    let timed_out = Step::Stop(Stop::TimedOut);
    let rows: Vec<(&str, MemberState, Step, Step)> = vec![
        ("no learner yet", before(), Step::Join, timed_out.clone()),
        (
            "catching up: the learner goes on following",
            behind,
            Step::CatchUp,
            timed_out.clone(),
        ),
        (
            "building views and sinks",
            building,
            Step::ViewsAndSinks,
            timed_out.clone(),
        ),
        (
            "no leader known",
            no_leader,
            Step::Wait(Wait::Leader),
            timed_out.clone(),
        ),
        (
            "its change registered: the primary would refuse the drop",
            registered,
            Step::Commit,
            timed_out.clone(),
        ),
        (
            "its change handed out",
            handed_out,
            Step::Commit,
            timed_out.clone(),
        ),
        (
            "committed, not yet durable",
            committed,
            Step::Commit,
            timed_out.clone(),
        ),
        (
            "waiting for another change",
            waiting,
            Step::Wait(Wait::OtherChange(other)),
            Step::DropLearner,
        ),
        (
            "waiting for another change before the transfer",
            waiting_to_transfer,
            Step::Wait(Wait::OtherChange(other)),
            Step::DropLearner,
        ),
    ];
    for (what, s, next, give_up) in rows {
        assert_eq!(m.next(&s), next, "{what}");
        assert_eq!(m.give_up(&s), give_up, "{what}");
        assert_eq!(
            m.clone().with_keep_learner(true).give_up(&s),
            timed_out,
            "{what}, told to keep its learner"
        );
    }
}

#[test]
fn only_members_of_the_new_list_count_toward_the_forget() {
    let m = the_move();
    let committed = |durable: Vec<NodeId>| {
        let mut s = MemberState::default();
        s.members = vec![(4, 40), (2, 20), (3, 30)];
        s.leader = Some(2);
        s.durable = durable;
        s
    };
    // `from` adopted the entry that removed it, and reports it durable: it
    // is no member and does not count.
    assert_eq!(m.next(&committed(vec![FROM, 4])), Step::Commit);
    // Nor does a node reported twice, nor one that is no member.
    assert_eq!(m.next(&committed(vec![4, 4])), Step::Commit);
    assert_eq!(m.next(&committed(vec![4, 9])), Step::Commit);
    assert_eq!(m.next(&committed(vec![])), Step::Commit);
    // Two of the three new members make a majority.
    assert_eq!(m.next(&committed(vec![FROM, 4, 2])), Step::Forget);
    assert_eq!(m.next(&committed(vec![3, 2])), Step::Forget);
}

#[test]
fn a_move_whose_from_was_added_back_under_another_stint_by_another_tool_forgets_nothing() {
    // This move committed; meanwhile another tool added `from` back to the
    // partition, which gave its replica stint 11.
    let m = the_move();
    let mut s = MemberState::default();
    s.members = vec![(FROM, 11), (TO, 40), (3, 30)];
    s.leader = Some(3);
    s.durable = vec![TO, 3];
    assert_eq!(m.next(&s), Step::Stop(Stop::FromNotMember));
    assert_eq!(
        m.clone().with_to_stint(40).next(&s),
        Step::Stop(Stop::FromNotMember)
    );
    s.durable = vec![FROM, TO, 3];
    assert_eq!(m.next(&s), Step::Stop(Stop::FromNotMember));
    s.durable = vec![];
    assert_eq!(m.next(&s), Step::Stop(Stop::FromNotMember));
    // A cancel still says the move is committed.
    assert_eq!(m.cancel(&s, false), Step::Stop(Stop::Committed));
    // The move, committed, with `from` gone: the forget as before.
    s.members = vec![(TO, 40), (3, 30), (5, 50)];
    s.durable = vec![TO, 3];
    assert_eq!(m.next(&s), Step::Forget);
}

#[test]
fn a_move_whose_from_left_by_another_change_drops_its_own_learner_first() {
    // Another move took `from` out of the partition, to node 5.
    let m = the_move();
    let gone = |learner: Option<Learner>| {
        let mut s = MemberState::default();
        s.members = vec![(2, 20), (3, 30), (5, 50)];
        s.leader = Some(2);
        s.learner = learner;
        s.caught_up = true;
        s
    };
    assert_eq!(m.next(&gone(Some(ours()))), Step::DropLearner);
    assert_eq!(
        m.clone().with_to_stint(40).next(&gone(Some(ours()))),
        Step::DropLearner
    );
    // Told to keep it, or once it is gone, or with another move's learner
    // there, the move stops.
    assert_eq!(
        m.clone().with_keep_learner(true).next(&gone(Some(ours()))),
        Step::Stop(Stop::FromNotMember)
    );
    assert_eq!(m.next(&gone(None)), Step::Stop(Stop::FromNotMember));
    let other = Learner::new(40, Some((2, 20)));
    assert_eq!(m.next(&gone(Some(other))), Step::Stop(Stop::FromNotMember));
    // `from` back under another stint, the target not a member: the same.
    let mut back = gone(Some(ours()));
    back.members = vec![(FROM, 11), (2, 20), (3, 30)];
    assert_eq!(m.next(&back), Step::DropLearner);
    // A cancel drops it too.
    assert_eq!(m.cancel(&gone(Some(ours())), false), Step::DropLearner);
}

#[test]
fn a_move_tells_its_ends_and_their_stints() {
    let m = MoveStep::new(7, FROM, 10, TO);
    assert_eq!(m.partition(), 7);
    assert_eq!(m.from(), FROM);
    assert_eq!(m.from_stint(), 10);
    assert_eq!(m.to(), TO);
    assert_eq!(m.to_stint(), None);
    // The stint the join answered, not one read from a learner.
    assert_eq!(m.clone().with_to_stint(40).to_stint(), Some(40));
    assert!(m.owns(&own_change(), &ready()));
    assert_eq!(m.to_stint(), None);
}

// A client's routes.

#[test]
fn max_hops_defaults_to_three() {
    assert_eq!(MAX_HOPS, 3);
    let routes = Routes::new(8, vec![addr(1, 7000)]);
    assert_eq!(routes.max_hops(), 3);
}

#[test]
fn routes_merge_by_count_epoch_and_view_and_the_later_wins_at_equal_rank() {
    let mut routes = Routes::new(8, vec![]);
    routes.learn(&entry(2, 0, 5, Some(1), Some(1), &[1, 2, 3]), false);
    routes.learn(&entry(2, 0, 5, Some(2), Some(2), &[1, 2, 3]), false);
    assert_eq!(routes.route(2).unwrap().leader(), Some(2));
    routes.learn(&entry(2, 0, 4, Some(9), Some(3), &[1, 2, 3]), false);
    assert_eq!(routes.route(2).unwrap().leader(), Some(2), "an older epoch");
    routes.learn(&entry(2, 0, 5, Some(2), Some(3), &[1, 2, 3]), false);
    assert_eq!(
        routes.route(2).unwrap().leader(),
        Some(3),
        "equal: the later"
    );
    routes.learn(&entry(2, 1, 1, None, Some(1), &[1, 4, 5]), false);
    let route = routes.route(2).unwrap();
    assert_eq!(route.count(), 1);
    assert_eq!(route.members(), &[1, 4, 5]);
    assert_eq!(routes.address(4), Some(addr(4, 7000).as_str()));
    assert!(routes.route(3).is_none());
}

#[test]
fn an_own_answer_replaces_a_relayed_route_once_it_has_failed() {
    let mut routes = Routes::new(8, vec![]);
    let wrong = entry(1, 0, 9, None, Some(7), &[7, 8, 9]);
    let real = entry(1, 0, 5, Some(3), Some(1), &[1, 2, 3]);
    routes.learn(&wrong, false);
    routes.learn(&real, true);
    assert_eq!(routes.route(1).unwrap().leader(), Some(7), "not failed yet");
    // Node 7, named by the relayed route, does not hold the partition.
    routes.refused(1, 7, &addr(7, 7000), None, false);
    assert!(routes.route(1).unwrap().failed());
    routes.learn(&real, true);
    let route = routes.route(1).unwrap();
    assert_eq!(route.leader(), Some(1));
    assert!(route.own());
    // A relayed entry never replaces the own route until a node of it fails.
    routes.learn(&wrong, false);
    assert_eq!(routes.route(1).unwrap().leader(), Some(1));
    routes.failed(1, Some(1), &addr(1, 7000));
    routes.learn(&wrong, false);
    assert_eq!(routes.route(1).unwrap().leader(), Some(7));
}

#[test]
fn a_wrong_entry_relayed_by_the_node_that_refuses_costs_one_failure() {
    let mut routes = Routes::new(8, vec![]);
    let wrong = entry(1, 0, 9, None, Some(7), &[7, 8, 9]);
    let real = entry(1, 0, 5, Some(3), Some(1), &[1, 2, 3]);
    routes.learn(&wrong, false);
    // Node 7 holds no replica, refuses, and relays the same wrong entry from
    // its own table.
    assert_eq!(
        routes.refused(1, 7, &addr(7, 7000), Some(&wrong), false),
        None
    );
    assert!(routes.route(1).unwrap().failed());
    // The first own answer replaces it, though it ranks lower.
    routes.learn(&real, true);
    let route = routes.route(1).unwrap();
    assert_eq!(route.leader(), Some(1));
    assert!(route.own());
}

#[test]
fn a_last_answer_that_fails_is_dropped_and_the_seeds_are_tried() {
    let seeds = vec![addr(1, 7000), addr(2, 7000)];
    let mut routes = Routes::new(8, seeds.clone());
    let nine = addr(9, 7000);
    routes.answered(3, None, &nine);
    assert_eq!(routes.target(0), Target::Answered(&nine));
    routes.failed(0, None, &nine);
    assert_eq!(routes.target(0), Target::Seed(&seeds[0]));
    routes.failed(0, None, &seeds[0]);
    assert_eq!(routes.target(0), Target::Seed(&seeds[1]));
}

#[test]
fn a_refusal_from_the_routes_own_leader_marks_the_leader_unknown() {
    let mut routes = Routes::new(8, vec![]);
    let e = entry(4, 0, 5, Some(3), Some(1), &[1, 2, 3]);
    routes.learn(&e, true);
    assert!(matches!(routes.target(4), Target::Leader(1, _)));
    // The leader refuses at the same count, epoch and view: a view change.
    let hop = routes.refused(4, 1, &addr(1, 7000), Some(&e), true);
    assert_eq!(hop, None);
    assert_eq!(routes.route(4).unwrap().leader(), None);
    assert!(matches!(routes.target(4), Target::Member(_, _)));
    // A refusal that names a newer leader: the hop goes there.
    let newer = entry(4, 0, 5, Some(4), Some(2), &[1, 2, 3]);
    assert_eq!(
        routes.refused(4, 3, &addr(3, 7000), Some(&newer), true),
        Some(2)
    );
    assert!(matches!(routes.target(4), Target::Leader(2, _)));
}

#[test]
fn a_request_goes_to_the_leader_then_a_member_then_the_last_answer_then_the_seeds() {
    let seeds = vec![addr(1, 7000), addr(2, 7000)];
    let mut routes = Routes::new(8, seeds.clone());
    assert_eq!(routes.target(0), Target::Seed(&seeds[0]));
    routes.failed(0, None, &seeds[0]);
    assert_eq!(routes.target(0), Target::Seed(&seeds[1]));
    routes.answered(0, None, &addr(9, 7000));
    let nine = addr(9, 7000);
    assert_eq!(routes.target(0), Target::Answered(&nine));
    routes.learn(&entry(0, 0, 1, Some(1), Some(3), &[3, 4, 5]), true);
    assert!(matches!(routes.target(0), Target::Leader(3, _)));
    routes.failed(0, Some(3), &addr(3, 7000));
    assert!(matches!(routes.target(0), Target::Member(4, _)));
    routes.failed(0, Some(4), &addr(4, 7000));
    assert!(matches!(routes.target(0), Target::Member(5, _)));
    // A reply that carries a position names the node that led.
    routes.answered(0, Some(5), &addr(5, 7000));
    assert!(matches!(routes.target(0), Target::Leader(5, _)));
}

/// A fleet's answers to a client, from settled tables.
struct Fleet {
    /// The entry in force for each partition.
    truth: Vec<Entry>,
    /// Each node's table.
    tables: BTreeMap<NodeId, Table>,
    /// Nodes that held a partition and were moved off it, with the record
    /// they kept.
    retired: BTreeMap<(NodeId, u32), Entry>,
}

/// What a node answers to a request for a partition.
enum Reply {
    /// The node leads it and answered.
    Answered,
    /// A refusal with code 13's fields, and whether they are the node's own.
    Refused(Entry, bool),
}

impl Fleet {
    fn new(nodes: &[NodeId], partitions: u32) -> Fleet {
        let lists = ring(nodes, partitions, 3).unwrap();
        let truth: Vec<Entry> = lists
            .iter()
            .enumerate()
            .map(|(p, list)| entry(p as u32, 0, 1, Some(1), Some(list[0]), list))
            .collect();
        let mut fleet = Fleet {
            truth,
            tables: BTreeMap::new(),
            retired: BTreeMap::new(),
        };
        for &n in nodes {
            fleet.tables.insert(n, Table::new(partitions).unwrap());
        }
        fleet.settle();
        fleet
    }

    fn settle(&mut self) {
        for table in self.tables.values_mut() {
            for e in &self.truth {
                table.merge(e.clone(), Source::Sent).unwrap();
            }
        }
    }

    fn ask(&self, node: NodeId, p: u32) -> Reply {
        let e = &self.truth[p as usize];
        if e.leader() == Some(node) {
            Reply::Answered
        } else if e.is_member(node) {
            Reply::Refused(e.clone(), true)
        } else {
            let table = self.tables[&node].get(p).unwrap().entry().clone();
            let kept = self.retired.get(&(node, p)).cloned();
            Reply::Refused(kept.map_or(table.clone(), |k| k.max(table)), false)
        }
    }

    /// Moves `from` off partition `p` to `to`, as a move's steps do.
    fn moves(&mut self, p: u32, from: NodeId, to: NodeId) {
        let old = self.truth[p as usize].clone();
        let mut nodes: Vec<NodeId> = old.members().iter().map(|m| m.node()).collect();
        let at = nodes.iter().position(|&n| n == from).unwrap();
        nodes[at] = to;
        let leader = if old.leader() == Some(from) {
            nodes.iter().copied().find(|&n| n != to).unwrap()
        } else {
            old.leader().unwrap()
        };
        let view = old.view().unwrap() + 2;
        self.truth[p as usize] = entry(p, 0, old.epoch() + 1, Some(view), Some(leader), &nodes);
        self.retired.insert((from, p), old);
        self.settle();
    }
}

/// Sends one request for `p` and returns the hops it took.
fn call(fleet: &Fleet, routes: &mut Routes, p: u32, node_of: &BTreeMap<String, NodeId>) -> u32 {
    let mut hops = 0;
    let mut next = None;
    loop {
        let (node, at) = match next.take() {
            Some(n) => (n, addr(n, 7000)),
            None => match routes.target(p) {
                Target::Leader(n, a) | Target::Member(n, a) => (n, a.to_owned()),
                Target::Answered(a) | Target::Seed(a) => (node_of[a], a.to_owned()),
                other => panic!("nowhere to send: {other:?}"),
            },
        };
        match fleet.ask(node, p) {
            Reply::Answered => {
                routes.answered(p, Some(node), &at);
                return hops;
            }
            Reply::Refused(e, own) => {
                hops += 1;
                assert!(hops <= routes.max_hops(), "partition {p}: past max_hops");
                next = routes.refused(p, node, &at, Some(&e), own);
            }
        }
    }
}

#[test]
fn a_client_given_one_node_of_seven_takes_one_hop_and_two_after_a_move() {
    let nodes: Vec<NodeId> = (1..=7).collect();
    let partitions = 49;
    let node_of: BTreeMap<String, NodeId> = nodes.iter().map(|&n| (addr(n, 7000), n)).collect();
    let mut fleet = Fleet::new(&nodes, partitions);
    for seed in &nodes {
        let mut routes = Routes::new(partitions, vec![addr(*seed, 7000)]);
        for p in 0..partitions {
            assert!(
                call(&fleet, &mut routes, p, &node_of) <= 1,
                "seed {seed} partition {p}"
            );
        }
    }
    // Every partition moves one replica: its leader off half the time,
    // a backup otherwise. Clients keep their routes from before.
    let mut clients: Vec<Routes> = nodes
        .iter()
        .map(|&seed| {
            let mut routes = Routes::new(partitions, vec![addr(seed, 7000)]);
            for p in 0..partitions {
                call(&fleet, &mut routes, p, &node_of);
            }
            routes
        })
        .collect();
    for p in 0..partitions {
        let e = fleet.truth[p as usize].clone();
        let list: Vec<NodeId> = e.members().iter().map(|m| m.node()).collect();
        let from = if p % 2 == 0 { list[0] } else { list[2] };
        let to = *nodes.iter().find(|n| !list.contains(n)).unwrap();
        fleet.moves(p, from, to);
    }
    let mut most = 0;
    for routes in &mut clients {
        for p in 0..partitions {
            let hops = call(&fleet, routes, p, &node_of);
            assert!(hops <= 2, "partition {p}: {hops} hops after a move");
            most = most.max(hops);
        }
    }
    println!("at most {most} hops after a move");
}

#[test]
fn a_client_whose_route_names_only_members_that_cannot_be_reached_tries_each_once_then_a_seed() {
    let seeds = vec![addr(1, 7000), addr(2, 7000)];
    for own in [false, true] {
        let mut routes = Routes::new(8, seeds.clone());
        routes.learn(&entry(0, 0, 1, Some(1), Some(3), &[3, 4, 5]), own);
        // No node of the route answers: each is tried once, then a seed.
        let mut tried = Vec::new();
        loop {
            match routes.target(0) {
                Target::Leader(n, a) | Target::Member(n, a) => {
                    let a = a.to_owned();
                    tried.push(n);
                    assert!(tried.len() <= 3, "own {own}: tried {tried:?}");
                    routes.failed(0, Some(n), &a);
                }
                Target::Seed(a) => {
                    assert_eq!(a, seeds[0]);
                    break;
                }
                other => panic!("own {own}: {other:?}"),
            }
        }
        assert_eq!(tried, [3, 4, 5], "own {own}");
    }
}

#[test]
fn a_seed_that_relays_the_same_entry_sends_the_client_back_to_its_members_only_after_a_lap_of_the_seeds()
 {
    let seeds = vec![addr(1, 7000), addr(2, 7000)];
    let mut routes = Routes::new(8, seeds.clone());
    let stale = entry(0, 0, 1, Some(1), Some(3), &[3, 4, 5]);
    routes.learn(&stale, false);
    for lap in 0..3 {
        // Every member is tried once, the leader first.
        for n in [3, 4, 5] {
            let at = match routes.target(0) {
                Target::Leader(m, a) | Target::Member(m, a) => {
                    assert_eq!(m, n, "lap {lap}");
                    a.to_owned()
                }
                other => panic!("lap {lap}: {other:?}"),
            };
            routes.failed(0, Some(n), &at);
        }
        // Each seed, which holds no replica, refuses and relays the same
        // entry, which names a leader already tried: no hop, and the next
        // seed rather than the dead members again.
        for (i, s) in [1, 2].into_iter().enumerate() {
            assert_eq!(routes.target(0), Target::Seed(&seeds[i]), "lap {lap}");
            assert_eq!(
                routes.refused(0, s, &seeds[i], Some(&stale), false),
                None,
                "lap {lap}"
            );
        }
    }
    // After a lap of the seeds the members are tried again; one that has
    // come back answers.
    assert!(matches!(routes.target(0), Target::Leader(3, _)));
    routes.failed(0, Some(3), &addr(3, 7000));
    assert!(matches!(routes.target(0), Target::Member(4, _)));
    routes.answered(0, Some(4), &addr(4, 7000));
    assert!(matches!(routes.target(0), Target::Leader(4, _)));
    // The answer cleared what was tried: if 4 fails, 3 is tried again.
    routes.failed(0, Some(4), &addr(4, 7000));
    assert!(matches!(routes.target(0), Target::Member(3, _)));
}

/// Sends one request for `p` to a fleet where the nodes in `dead` cannot be
/// reached, as a client does; returns the failures and the refusals it met.
fn reach(
    fleet: &Fleet,
    routes: &mut Routes,
    p: u32,
    node_of: &BTreeMap<String, NodeId>,
    dead: &BTreeSet<NodeId>,
) -> (u32, u32) {
    let (mut failures, mut refusals) = (0, 0);
    let mut next = None;
    loop {
        assert!(
            failures + refusals <= 16,
            "partition {p}: no answer after {failures} failures and {refusals} refusals"
        );
        let (node, at, named) = match next.take() {
            Some(n) => (n, addr(n, 7000), true),
            None => match routes.target(p) {
                Target::Leader(n, a) | Target::Member(n, a) => (n, a.to_owned(), true),
                Target::Answered(a) | Target::Seed(a) => (node_of[a], a.to_owned(), false),
                other => panic!("nowhere to send: {other:?}"),
            },
        };
        if dead.contains(&node) {
            failures += 1;
            routes.failed(p, named.then_some(node), &at);
            continue;
        }
        match fleet.ask(node, p) {
            Reply::Answered => {
                routes.answered(p, Some(node), &at);
                return (failures, refusals);
            }
            Reply::Refused(e, own) => {
                refusals += 1;
                next = routes.refused(p, node, &at, Some(&e), own);
            }
        }
    }
}

#[test]
fn a_client_finds_a_partition_through_a_seed_once_every_node_of_its_route_is_gone() {
    let nodes: Vec<NodeId> = (1..=9).collect();
    let partitions = 9;
    let node_of: BTreeMap<String, NodeId> = nodes.iter().map(|&n| (addr(n, 7000), n)).collect();
    let fleet = Fleet::new(&nodes, partitions);
    for p in 0..partitions {
        let old: Vec<NodeId> = fleet.truth[p as usize]
            .members()
            .iter()
            .map(|m| m.node())
            .collect();
        let fresh: Vec<NodeId> = nodes.iter().copied().filter(|n| !old.contains(n)).collect();
        let seed = fresh[3];
        // The client learned every route, from a seed that then goes on.
        let mut routes = Routes::new(partitions, vec![addr(seed, 7000)]);
        for q in 0..partitions {
            call(&fleet, &mut routes, q, &node_of);
        }
        // Every replica of `p` moves to a node outside its list, and the
        // three nodes it left cannot be reached.
        let mut moved = Fleet::new(&nodes, partitions);
        for (&from, &to) in old.iter().zip(&fresh) {
            moved.moves(p, from, to);
        }
        let dead: BTreeSet<NodeId> = old.iter().copied().collect();
        let (failures, refusals) = reach(&moved, &mut routes, p, &node_of, &dead);
        // Each dead member once, the last answered address if it was one of
        // them, then the seed and the leader it names.
        assert!(failures <= 4, "partition {p}: {failures} failures");
        assert!(refusals <= 1, "partition {p}: {refusals} refusals");
    }
}

#[test]
fn a_barred_address_is_never_a_target_again() {
    let seeds = vec![addr(1, 7000), addr(2, 7000), addr(3, 7000)];
    let mut routes = Routes::new(8, seeds.clone());
    // A seed whose hello named another fleet.
    routes.bar(&seeds[0]);
    assert_eq!(routes.target(0), Target::Seed(&seeds[1]));
    routes.failed(0, None, &seeds[1]);
    assert_eq!(routes.target(0), Target::Seed(&seeds[2]));
    routes.failed(0, None, &seeds[2]);
    assert_eq!(routes.target(0), Target::Seed(&seeds[1]));
    // The address that answered, once barred, is passed over.
    routes.answered(0, None, &seeds[2]);
    assert_eq!(routes.target(0), Target::Answered(&seeds[2]));
    routes.bar(&seeds[2]);
    assert_eq!(routes.target(0), Target::Seed(&seeds[1]));
    // So is a member at a barred address.
    routes.learn(&entry(0, 0, 1, Some(1), Some(4), &[4, 5, 6]), true);
    assert!(matches!(routes.target(0), Target::Leader(4, _)));
    routes.bar(&addr(4, 7000));
    assert!(matches!(routes.target(0), Target::Member(5, _)));
    // Every seed barred: once the route's members are tried they are tried
    // again, as for a client with no seeds.
    routes.bar(&seeds[1]);
    routes.failed(0, Some(5), &addr(5, 7000));
    assert!(matches!(routes.target(0), Target::Member(6, _)));
    routes.failed(0, Some(6), &addr(6, 7000));
    assert!(matches!(routes.target(0), Target::Member(5, _)));
    // With no route either: nowhere.
    assert_eq!(routes.target(1), Target::Nowhere);
}

#[test]
fn a_failure_moves_past_only_the_address_that_failed() {
    let seeds = vec![addr(1, 7000), addr(2, 7000)];
    let nine = addr(9, 7000);
    let mut routes = Routes::new(8, seeds.clone());
    // One request went to the first seed; meanwhile another was answered
    // at 9. The seed's failure does not forget 9.
    routes.answered(1, None, &nine);
    routes.failed(0, None, &seeds[0]);
    assert_eq!(routes.target(0), Target::Answered(&nine));
    routes.failed(0, None, &nine);
    assert_eq!(routes.target(0), Target::Seed(&seeds[1]));
    // A failure at an address that is neither changes nothing.
    routes.failed(0, None, &seeds[0]);
    routes.failed(0, None, &nine);
    assert_eq!(routes.target(0), Target::Seed(&seeds[1]));
    // Nor does a member's failure at an address it no longer has.
    routes.learn(&entry(0, 0, 1, Some(1), Some(4), &[4, 5, 6]), true);
    routes.failed(0, Some(4), &addr(4, 7999));
    assert!(matches!(routes.target(0), Target::Leader(4, _)));
}

/// An entry whose members are `nodes`, each with only a client address at
/// `port`.
fn entry_at(p: u32, epoch: u64, nodes: &[NodeId], port: u16) -> Entry {
    let members = nodes
        .iter()
        .map(|&n| {
            let at = vec![Address::new(USE_CLIENT, &addr(n, port)).unwrap()];
            Member::new(n, u64::from(n) * 10, at).unwrap()
        })
        .collect();
    Entry::new(p, 0, epoch, Some(1), Some(nodes[0]), members).unwrap()
}

#[test]
fn a_relayed_entry_fills_gaps_in_the_address_book_and_overwrites_nothing() {
    let mut routes = Routes::new(8, vec![]);
    // Node 3's new address, from its own answer for partition 1.
    routes.learn(&entry_at(1, 5, &[3, 4], 7001), true);
    assert_eq!(routes.address(3), Some(addr(3, 7001).as_str()));
    // A table's older entry for partition 2, relayed, still names the old
    // one: it takes partition 2's route and fills the gap for node 8, and
    // leaves node 3's address be.
    routes.learn(&entry_at(2, 2, &[3, 8], 7000), false);
    assert_eq!(routes.route(2).unwrap().members(), &[3, 8]);
    assert_eq!(routes.address(3), Some(addr(3, 7001).as_str()));
    assert_eq!(routes.address(8), Some(addr(8, 7000).as_str()));
    // An own entry that takes the route overwrites.
    routes.learn(&entry_at(2, 3, &[3, 8], 7002), true);
    assert_eq!(routes.address(3), Some(addr(3, 7002).as_str()));
    assert_eq!(routes.address(8), Some(addr(8, 7002).as_str()));
    // One that does not take it, a lower one, does not.
    routes.learn(&entry_at(2, 1, &[3, 8], 7003), true);
    assert_eq!(routes.address(3), Some(addr(3, 7002).as_str()));
    // An answer does.
    routes.answered(2, Some(3), &addr(3, 7004));
    assert_eq!(routes.address(3), Some(addr(3, 7004).as_str()));
}

#[test]
fn archive_full_nodes_roundtrip_and_rank_last_in_preferred_leaders() {
    let base = NodeEntry::new(3, 2, 9, false, true, vec![1, 4]).unwrap();
    assert!(!base.archive_full());
    let full = base.with_archive_full(true);
    assert!(full.archive_full());
    assert!(!full.draining());
    assert!(full.caught_up());
    assert_eq!(full.unheard(), &[1, 4]);
    let decoded = NodeEntry::decode(full.bytes()).unwrap();
    assert_eq!(decoded, full);
    assert!(decoded.archive_full());
    assert_eq!(full.with_archive_full(false), base);

    // 6 partitions across nodes [0, 1, 2], all currently led by node 0.
    // Once node 0 marks `archive_full`, `preferred_leaders` must steer all 6
    // partitions to nodes 1 and 2 (3 each) while keeping node 0 in `eligible`.
    let mut lists = Lists::new(vec![vec![0, 1, 2]; 6]).unwrap();
    lists.set_leaders(&[Some(0); 6]).unwrap();
    let mut marks = Marks::new();
    marks.insert(
        NodeEntry::new(0, 2, 1, false, true, Vec::new())
            .unwrap()
            .with_archive_full(true),
    );
    let answer = preferred_leaders(CLUSTER, &lists, &marks);
    assert_eq!(answer.eligible(), &[0, 1, 2]);
    assert_eq!(
        answer.count(0),
        0,
        "archive_full node 0 must not lead when peers have room"
    );
    assert_eq!(answer.count(1), 3);
    assert_eq!(answer.count(2), 3);

    // Fallback: when every eligible member of partition 0 is `archive_full`
    // (`[0, 1]`), partition 0 still picks one of `[0, 1]` instead of `None`,
    // while partition 1 (`[0, 1, 2]`) picks node 2 (the member with room).
    let mixed = Lists::new(vec![vec![0, 1], vec![0, 1, 2]]).unwrap();
    let mut both_full = Marks::new();
    both_full.insert(
        NodeEntry::new(0, 2, 1, false, true, Vec::new())
            .unwrap()
            .with_archive_full(true),
    );
    both_full.insert(
        NodeEntry::new(1, 2, 1, false, true, Vec::new())
            .unwrap()
            .with_archive_full(true),
    );
    let fallback = preferred_leaders(CLUSTER, &mixed, &both_full);
    assert!(
        matches!(fallback.get(0), Some(0 | 1)),
        "all-full partition must still pick an eligible member: {:?}",
        fallback.get(0)
    );
    assert_eq!(
        fallback.get(1),
        Some(2),
        "partition with a room member must pick node 2"
    );
}
