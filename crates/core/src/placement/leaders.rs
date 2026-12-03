//! The leader each partition should have, from the lists and the nodes'
//! marks.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::{
    Entry, MAX_MEMBERS, MAX_PARTITIONS, NodeEntry, NodeId, PlacementError, Slot, Table, is_node,
};
use crate::ids::hash64;

/// Each partition's members and present leader, as a table holds them, for
/// [`preferred_leaders`] and the planner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lists {
    pub(super) lists: Vec<Vec<NodeId>>,
    pub(super) leaders: Vec<Option<NodeId>>,
    version: u64,
}

impl Lists {
    /// Lists with no present leaders and version 0. A list may be empty: the
    /// table knows nothing of that partition. Refused: more than
    /// [`MAX_PARTITIONS`] lists, or a list of more than [`MAX_MEMBERS`], with
    /// a node twice, or naming node 65,535.
    pub fn new(lists: Vec<Vec<NodeId>>) -> Result<Lists, PlacementError> {
        todo!()
    }

    /// The lists a table holds: each slot's members and leader, and the
    /// table's version.
    pub fn from_table(table: &Table) -> Lists {
        todo!()
    }

    /// The count of partitions.
    pub fn partitions(&self) -> u32 {
        todo!()
    }

    /// The table version the lists were read at; 0 if they were not.
    pub fn version(&self) -> u64 {
        todo!()
    }

    /// Partition `p`'s members; none if `p` is outside.
    pub fn members(&self, p: u32) -> &[NodeId] {
        todo!()
    }

    /// Partition `p`'s present leader.
    pub fn leader(&self, p: u32) -> Option<NodeId> {
        todo!()
    }

    /// Sets partition `p`'s present leader. Refused if `p` is outside or the
    /// leader is not a member.
    pub fn set_leader(&mut self, p: u32, leader: Option<NodeId>) -> Result<(), PlacementError> {
        todo!()
    }

    /// Sets every present leader, as [`Lists::set_leader`] does each, or none
    /// if any is refused or the count is not the count of partitions.
    pub fn set_leaders(&mut self, leaders: &[Option<NodeId>]) -> Result<(), PlacementError> {
        todo!()
    }

    /// Sets partition `p`'s members. A present leader no longer a member is
    /// forgotten.
    pub fn set(&mut self, p: u32, list: Vec<NodeId>) -> Result<(), PlacementError> {
        todo!()
    }
}

fn check_list(list: &[NodeId]) -> Result<(), PlacementError> {
    if list.len() > MAX_MEMBERS {
        return Err(PlacementError::Invalid("a list of more than 15"));
    }
    for (i, &n) in list.iter().enumerate() {
        if !is_node(n) || list[..i].contains(&n) {
            return Err(PlacementError::Invalid("a node twice, or node 65,535"));
        }
    }
    Ok(())
}

/// What the nodes say of themselves ([`NodeEntry`]), and which of them are
/// stale: their counters have not risen for the stale setting, so they do
/// not vote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Marks {
    entries: BTreeMap<NodeId, NodeEntry>,
    stale: BTreeSet<NodeId>,
}

impl Marks {
    /// No marks: every node caught up, none draining, none unheard.
    pub fn new() -> Marks {
        todo!()
    }

    /// The node entries a table holds, with `stale` marked stale.
    pub fn from_table(table: &Table, stale: &[NodeId]) -> Marks {
        todo!()
    }

    /// Takes a node entry, keeping the higher of two for one node.
    pub fn insert(&mut self, entry: NodeEntry) {
        todo!()
    }

    /// Marks `node` stale.
    pub fn set_stale(&mut self, node: NodeId) {
        todo!()
    }

    /// The entry for `node`, if any.
    pub fn get(&self, node: NodeId) -> Option<&NodeEntry> {
        todo!()
    }

    /// Whether `node` is stale.
    pub fn is_stale(&self, node: NodeId) -> bool {
        todo!()
    }

    /// The nodes that are down, rising.
    ///
    /// A node's voters are its link peers in `lists` (the nodes it shares a
    /// partition with) that are not stale. A voter without an entry votes
    /// that it hears the node. A node is down when more than half its voters
    /// list it unheard.
    pub fn down(&self, lists: &Lists) -> Vec<NodeId> {
        todo!()
    }

    /// Whether `node` may lead: not draining, caught up, and not down.
    fn may_lead(&self, node: NodeId, down: &BTreeSet<NodeId>) -> bool {
        !down.contains(&node)
            && self
                .get(node)
                .is_none_or(|e| !e.draining() && e.caught_up())
    }
}

/// The preferred leader of each partition, and what it cost to find them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaders {
    leaders: Vec<Option<NodeId>>,
    eligible: Vec<NodeId>,
    counts: Vec<u32>,
    cap: u32,
    floor: u32,
    short: Vec<NodeId>,
    steps: u64,
    searches: u64,
    version: u64,
}

impl Leaders {
    /// Each partition's preferred leader; none for a partition with no
    /// eligible member.
    pub fn leaders(&self) -> &[Option<NodeId>] {
        todo!()
    }

    /// Partition `p`'s preferred leader.
    pub fn get(&self, p: u32) -> Option<NodeId> {
        todo!()
    }

    /// How many partitions `node` is the preferred leader of.
    pub fn count(&self, node: NodeId) -> u32 {
        todo!()
    }

    /// The most partitions any node leads: `ceil(P' / k)` for `P'`
    /// partitions with an eligible member and `k` eligible nodes, or the
    /// least that the lists allow if that is more.
    pub fn cap(&self) -> u32 {
        todo!()
    }

    /// `floor(P' / k)`: what the floor pass raises each node to where it can.
    pub fn floor(&self) -> u32 {
        todo!()
    }

    /// The eligible nodes the floor pass could not raise to the floor,
    /// rising.
    pub fn short(&self) -> &[NodeId] {
        todo!()
    }

    /// The nodes that may lead, rising: each holds a replica, is not
    /// draining, is caught up and is not down.
    pub fn eligible(&self) -> &[NodeId] {
        todo!()
    }

    /// The partition-member links examined: at most `3 L + searches L` for
    /// `L` links in all.
    pub fn steps(&self) -> u64 {
        todo!()
    }

    /// The searches for an augmenting path or a node above the floor.
    pub fn searches(&self) -> u64 {
        todo!()
    }

    /// The version of the lists the answer was computed from.
    pub fn version(&self) -> u64 {
        todo!()
    }

    /// Whether a primary whose own entry is `own` may act on this answer for
    /// its partition: its slot holds no other contents than `own`, and the
    /// answer is no older than the slot.
    pub fn may_act(&self, slot: &Slot, own: &Entry) -> bool {
        todo!()
    }
}

/// The rank of a partition in the order the passes take them.
fn order_key(cluster: u64, p: u32) -> u64 {
    let mut b = [0u8; 12];
    b[..8].copy_from_slice(&cluster.to_le_bytes());
    b[8..].copy_from_slice(&p.to_le_bytes());
    hash64(&b)
}

/// A node's rendezvous rank for a partition: the highest leads.
fn rendezvous(cluster: u64, p: u32, node: NodeId) -> u64 {
    let mut b = [0u8; 14];
    b[..8].copy_from_slice(&cluster.to_le_bytes());
    b[8..12].copy_from_slice(&p.to_le_bytes());
    b[12..].copy_from_slice(&node.to_le_bytes());
    hash64(&b)
}

/// The preferred leader of each partition.
///
/// The eligible nodes are those that hold a replica in `lists` and that the
/// marks show neither draining, behind nor [down](Marks::down); a node with
/// no entry is taken as caught up. With `P'` partitions that have an eligible
/// member and `k` eligible nodes, no node leads more than the cap,
/// `ceil(P' / k)`, unless the lists allow no less, when the cap is the least
/// they allow. The partitions are taken in the order of a hash of the
/// cluster identity and their number:
///
/// 1. a present leader that is eligible is kept while it is under the cap;
/// 2. the rest go by rendezvous among their eligible members under the cap,
///    the highest hash of cluster, partition and node winning;
/// 3. a partition whose eligible members are all at the cap takes one by an
///    augmenting path, found breadth first and lowest node first: each
///    partition on the path passes to the next member, and the last is under
///    the cap. Where none exists the cap is raised by one; if it was, the
///    passes run again with the final cap, so that the answer, fed back as
///    the present leaders, comes back the same;
/// 4. the floor pass: each node under `floor(P' / k)`, lowest first, takes
///    partitions by paths through partitions it is a member of, to their
///    leaders, ending at a node above the floor; each partition on the path
///    passes one step back. A node no path raises is [short](Leaders::short).
///
/// The same lists and marks give the same answer on every node.
pub fn preferred_leaders(cluster: u64, lists: &Lists, marks: &Marks) -> Leaders {
    todo!()
}

/// One computation's state: each partition's leader and each eligible node's
/// count, by place in `eligible`.
struct Run<'a> {
    cluster: u64,
    eligible: &'a [NodeId],
    cands: &'a [Vec<u32>],
    member_of: &'a [Vec<u32>],
    leader: Vec<Option<u32>>,
    count: Vec<u32>,
    led: Vec<Vec<u32>>,
    steps: u64,
    searches: u64,
}

impl Run<'_> {
    /// Passes 1 to 3 from nothing, with `cap` to start; returns the cap they
    /// ended at.
    fn assign(&mut self, order: &[u32], present: &[Option<u32>], mut cap: u32) -> u32 {
        let k = self.eligible.len();
        self.leader = vec![None; self.cands.len()];
        self.count = vec![0; k];
        self.led = vec![Vec::new(); k];
        // Pass 1: present leaders under the cap.
        for &p in order {
            if let Some(i) = present[p as usize]
                && self.count[i as usize] < cap
            {
                self.set(p, i);
            }
        }
        // Pass 2: rendezvous under the cap.
        let mut rest = Vec::new();
        for &p in order {
            if self.leader[p as usize].is_some() {
                continue;
            }
            self.steps += self.cands[p as usize].len() as u64;
            match self.pick(p, cap) {
                Some(i) => self.set(p, i),
                None => rest.push(p),
            }
        }
        // Pass 3: augmenting paths, raising the cap where there are none.
        // A failed search has looked at every member of `p`, each at the
        // cap, so after the raise the rendezvous among them costs nothing
        // more.
        for p in rest {
            if !self.augment(p, cap) {
                cap += 1;
                let best = self.pick(p, cap);
                self.set(p, best.expect("a live partition has an eligible member"));
            }
        }
        cap
    }

    fn set(&mut self, p: u32, i: u32) {
        self.leader[p as usize] = Some(i);
        self.count[i as usize] += 1;
        self.led[i as usize].push(p);
    }

    /// Moves `p` from its leader to `to`, leaving the counts as they are.
    fn pass(&mut self, p: u32, to: u32) {
        if let Some(from) = self.leader[p as usize] {
            let led = &mut self.led[from as usize];
            if let Some(at) = led.iter().position(|&q| q == p) {
                led.swap_remove(at);
            }
        }
        self.leader[p as usize] = Some(to);
        self.led[to as usize].push(p);
    }

    /// The rendezvous winner among `p`'s eligible members under `cap`; on
    /// equal hashes the lower node. The caller counts the steps.
    fn pick(&self, p: u32, cap: u32) -> Option<u32> {
        let mut best: Option<(u64, u32)> = None;
        for &i in &self.cands[p as usize] {
            if self.count[i as usize] >= cap {
                continue;
            }
            let rank = rendezvous(self.cluster, p, self.eligible[i as usize]);
            if best.is_none_or(|(r, _)| rank > r) {
                best = Some((rank, i));
            }
        }
        best.map(|(_, i)| i)
    }

    /// Gives `p` a leader by an augmenting path, if one exists under `cap`.
    /// A member of `p` already under the cap is a path of one step, chosen
    /// by rendezvous.
    fn augment(&mut self, p: u32, cap: u32) -> bool {
        self.searches += 1;
        self.steps += self.cands[p as usize].len() as u64;
        if let Some(i) = self.pick(p, cap) {
            self.set(p, i);
            return true;
        }
        let k = self.eligible.len();
        // How each node was reached: the partition it would take, and the
        // node that leads that partition now (none for `p` itself).
        let mut via: Vec<Option<(u32, Option<u32>)>> = vec![None; k];
        let mut seen_part = vec![false; self.cands.len()];
        let mut queue = VecDeque::new();
        seen_part[p as usize] = true;
        for &i in &self.cands[p as usize] {
            via[i as usize] = Some((p, None));
            queue.push_back(i);
        }
        let mut end = None;
        'search: while let Some(a) = queue.pop_front() {
            for qi in 0..self.led[a as usize].len() {
                let q = self.led[a as usize][qi];
                if seen_part[q as usize] {
                    continue;
                }
                seen_part[q as usize] = true;
                self.steps += self.cands[q as usize].len() as u64;
                for &b in &self.cands[q as usize] {
                    if via[b as usize].is_some() {
                        continue;
                    }
                    via[b as usize] = Some((q, Some(a)));
                    if self.count[b as usize] < cap {
                        end = Some(b);
                        break 'search;
                    }
                    queue.push_back(b);
                }
            }
        }
        let Some(end) = end else {
            return false;
        };
        let mut node = end;
        loop {
            let (q, from) = via[node as usize].expect("a node on the path was reached");
            self.pass(q, node);
            match from {
                Some(a) => node = a,
                None => break,
            }
        }
        self.count[end as usize] += 1;
        true
    }

    /// The floor pass; returns the nodes it could not raise.
    fn floor(&mut self, floor: u32) -> Vec<u32> {
        let k = self.eligible.len();
        let mut short = Vec::new();
        for u in 0..k as u32 {
            while self.count[u as usize] < floor {
                self.searches += 1;
                // How each node was reached: the partition it leads that the
                // node before it on the path is a member of, and that node.
                let mut via: Vec<Option<(u32, u32)>> = vec![None; k];
                let mut seen = vec![false; k];
                seen[u as usize] = true;
                let mut queue = VecDeque::from([u]);
                let mut end = None;
                'search: while let Some(x) = queue.pop_front() {
                    for &q in &self.member_of[x as usize] {
                        self.steps += 1;
                        let Some(w) = self.leader[q as usize] else {
                            continue;
                        };
                        if seen[w as usize] {
                            continue;
                        }
                        seen[w as usize] = true;
                        via[w as usize] = Some((q, x));
                        if self.count[w as usize] > floor {
                            end = Some(w);
                            break 'search;
                        }
                        queue.push_back(w);
                    }
                }
                let Some(end) = end else {
                    short.push(u);
                    break;
                };
                let mut node = end;
                loop {
                    let (q, x) = via[node as usize].expect("a node on the path was reached");
                    self.pass(q, x);
                    if x == u {
                        break;
                    }
                    node = x;
                }
                self.count[end as usize] -= 1;
                self.count[u as usize] += 1;
            }
        }
        short
    }
}
