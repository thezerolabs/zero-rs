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
        if lists.len() as u64 > u64::from(MAX_PARTITIONS) {
            return Err(PlacementError::Invalid("more than 2^31 lists"));
        }
        for list in &lists {
            check_list(list)?;
        }
        Ok(Lists {
            leaders: vec![None; lists.len()],
            lists,
            version: 0,
        })
    }

    /// The lists a table holds: each slot's members and leader, and the
    /// table's version.
    pub fn from_table(table: &Table) -> Lists {
        let mut lists = Vec::with_capacity(table.partitions() as usize);
        let mut leaders = Vec::with_capacity(table.partitions() as usize);
        for p in 0..table.partitions() {
            match table.get(p) {
                Some(slot) => {
                    let e = slot.entry();
                    lists.push(e.members().iter().map(|m| m.node()).collect());
                    leaders.push(e.leader());
                }
                None => {
                    lists.push(Vec::new());
                    leaders.push(None);
                }
            }
        }
        Lists {
            lists,
            leaders,
            version: table.version(),
        }
    }

    /// The count of partitions.
    pub fn partitions(&self) -> u32 {
        self.lists.len() as u32
    }

    /// The table version the lists were read at; 0 if they were not.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Partition `p`'s members; none if `p` is outside.
    pub fn members(&self, p: u32) -> &[NodeId] {
        self.lists.get(p as usize).map_or(&[], Vec::as_slice)
    }

    /// Partition `p`'s present leader.
    pub fn leader(&self, p: u32) -> Option<NodeId> {
        self.leaders.get(p as usize).copied().flatten()
    }

    /// Sets partition `p`'s present leader. Refused if `p` is outside or the
    /// leader is not a member.
    pub fn set_leader(&mut self, p: u32, leader: Option<NodeId>) -> Result<(), PlacementError> {
        let list = self
            .lists
            .get(p as usize)
            .ok_or(PlacementError::Invalid("a partition outside the lists"))?;
        if leader.is_some_and(|l| !list.contains(&l)) {
            return Err(PlacementError::Invalid("a leader that is not a member"));
        }
        self.leaders[p as usize] = leader;
        Ok(())
    }

    /// Sets every present leader, as [`Lists::set_leader`] does each, or none
    /// if any is refused or the count is not the count of partitions.
    pub fn set_leaders(&mut self, leaders: &[Option<NodeId>]) -> Result<(), PlacementError> {
        if leaders.len() != self.lists.len() {
            return Err(PlacementError::Invalid("not one leader for each partition"));
        }
        for (list, leader) in self.lists.iter().zip(leaders) {
            if leader.is_some_and(|l| !list.contains(&l)) {
                return Err(PlacementError::Invalid("a leader that is not a member"));
            }
        }
        self.leaders.copy_from_slice(leaders);
        Ok(())
    }

    /// Sets partition `p`'s members. A present leader no longer a member is
    /// forgotten.
    pub fn set(&mut self, p: u32, list: Vec<NodeId>) -> Result<(), PlacementError> {
        check_list(&list)?;
        let at = p as usize;
        if at >= self.lists.len() {
            return Err(PlacementError::Invalid("a partition outside the lists"));
        }
        if self.leaders[at].is_some_and(|l| !list.contains(&l)) {
            self.leaders[at] = None;
        }
        self.lists[at] = list;
        Ok(())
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
        Marks::default()
    }

    /// The node entries a table holds, with `stale` marked stale.
    pub fn from_table(table: &Table, stale: &[NodeId]) -> Marks {
        let mut marks = Marks::new();
        for slot in table.nodes() {
            marks.insert(slot.entry().clone());
        }
        for &n in stale {
            marks.set_stale(n);
        }
        marks
    }

    /// Takes a node entry, keeping the higher of two for one node.
    pub fn insert(&mut self, entry: NodeEntry) {
        match self.entries.get_mut(&entry.node()) {
            Some(held) if *held >= entry => {}
            Some(held) => *held = entry,
            None => {
                self.entries.insert(entry.node(), entry);
            }
        }
    }

    /// Marks `node` stale.
    pub fn set_stale(&mut self, node: NodeId) {
        self.stale.insert(node);
    }

    /// The entry for `node`, if any.
    pub fn get(&self, node: NodeId) -> Option<&NodeEntry> {
        self.entries.get(&node)
    }

    /// Whether `node` is stale.
    pub fn is_stale(&self, node: NodeId) -> bool {
        self.stale.contains(&node)
    }

    /// The nodes that are down, rising.
    ///
    /// A node's voters are its link peers in `lists` (the nodes it shares a
    /// partition with) that are not stale. A voter without an entry votes
    /// that it hears the node. A node is down when more than half its voters
    /// list it unheard.
    pub fn down(&self, lists: &Lists) -> Vec<NodeId> {
        let accused: BTreeSet<NodeId> = self
            .entries
            .values()
            .filter(|e| !self.is_stale(e.node()))
            .flat_map(|e| e.unheard().iter().copied())
            .collect();
        if accused.is_empty() {
            return Vec::new();
        }
        let mut peers: BTreeMap<NodeId, BTreeSet<NodeId>> = BTreeMap::new();
        for list in &lists.lists {
            for &x in list {
                if accused.contains(&x) {
                    let set = peers.entry(x).or_default();
                    set.extend(list.iter().copied().filter(|&y| y != x));
                }
            }
        }
        let mut down = Vec::new();
        for (&x, set) in &peers {
            let voters = set.iter().filter(|&&v| !self.is_stale(v));
            let (mut count, mut votes) = (0usize, 0usize);
            for &v in voters {
                count += 1;
                if self
                    .get(v)
                    .is_some_and(|e| e.unheard().binary_search(&x).is_ok())
                {
                    votes += 1;
                }
            }
            if 2 * votes > count {
                down.push(x);
            }
        }
        down
    }

    /// Whether `node` may lead: not draining, caught up, and not down.
    fn may_lead(&self, node: NodeId, down: &BTreeSet<NodeId>) -> bool {
        !down.contains(&node)
            && self
                .get(node)
                .is_none_or(|e| !e.draining() && e.caught_up())
    }

    /// Whether `node` reports its archive full or stopped and should be ranked
    /// after every eligible member that still has archive room.
    fn is_archive_full(&self, node: NodeId) -> bool {
        self.get(node).is_some_and(NodeEntry::archive_full)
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
        &self.leaders
    }

    /// Partition `p`'s preferred leader.
    pub fn get(&self, p: u32) -> Option<NodeId> {
        self.leaders.get(p as usize).copied().flatten()
    }

    /// How many partitions `node` is the preferred leader of.
    pub fn count(&self, node: NodeId) -> u32 {
        self.eligible
            .binary_search(&node)
            .map_or(0, |i| self.counts[i])
    }

    /// The most partitions any node leads: `ceil(P' / k)` for `P'`
    /// partitions with an eligible member and `k` eligible nodes, or the
    /// least that the lists allow if that is more.
    pub fn cap(&self) -> u32 {
        self.cap
    }

    /// `floor(P' / k)`: what the floor pass raises each node to where it can.
    pub fn floor(&self) -> u32 {
        self.floor
    }

    /// The eligible nodes the floor pass could not raise to the floor,
    /// rising.
    pub fn short(&self) -> &[NodeId] {
        &self.short
    }

    /// The nodes that may lead, rising: each holds a replica, is not
    /// draining, is caught up and is not down.
    pub fn eligible(&self) -> &[NodeId] {
        &self.eligible
    }

    /// The partition-member links examined: at most `3 L + searches L` for
    /// `L` links in all. A diagnostic, for measuring the cost: its value is
    /// no promise and may change with the method.
    pub fn steps(&self) -> u64 {
        self.steps
    }

    /// The searches for an augmenting path or a node above the floor: at
    /// most `3 P' + k`, as passes 1 to 3 run at most twice and search at
    /// most once for each partition each time, and the floor pass searches
    /// once for each raise, at most `P'` in all, and once for each node it
    /// leaves short. With the steps' bound, the worst case is
    /// `(3 P' + k + 3) L` links. A diagnostic, as [`Leaders::steps`] is.
    pub fn searches(&self) -> u64 {
        self.searches
    }

    /// The version of the lists the answer was computed from.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Whether a primary whose own entry is `own` may act on this answer for
    /// its partition: its slot holds no other contents than `own`, and the
    /// answer is no older than the slot.
    pub fn may_act(&self, slot: &Slot, own: &Entry) -> bool {
        !slot.entry().other_contents(own) && self.version >= slot.version()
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
///    the cap. Where none exists the cap is raised: by one at least, and to
///    what the nodes the search reached must carry, as no lower cap holds
///    the partitions only they can lead. If it was raised, the passes run
///    again with the final cap, so that the answer, fed back as the present
///    leaders, comes back the same;
/// 4. the floor pass: each node under `floor(P' / k)`, lowest first, takes
///    partitions by paths through partitions it is a member of, to their
///    leaders, ending at a node above the floor; each partition on the path
///    passes one step back. A node no path raises is [short](Leaders::short).
///
/// The same lists and marks give the same answer on every node.
///
/// The cost, in partition-member links examined, for `L` links: at most
/// `3 L`, and `L` more for each search, so `(3 P' + k + 3) L` in all. It is
/// linear while the leaders spread under the cap without searching, and
/// quadratic in the partitions at worst: when many partitions crowd onto a
/// few nodes, there are searches for most of them, and each may run
/// through most of the lists. It is for a helper thread, on copied lists,
/// not for a path that serves requests.
pub fn preferred_leaders(cluster: u64, lists: &Lists, marks: &Marks) -> Leaders {
    let down: BTreeSet<NodeId> = marks.down(lists).into_iter().collect();
    let holders: BTreeSet<NodeId> = lists.lists.iter().flatten().copied().collect();
    let eligible: Vec<NodeId> = holders
        .into_iter()
        .filter(|&n| marks.may_lead(n, &down))
        .collect();
    let k = eligible.len();
    let partitions = lists.lists.len();
    if k == 0 {
        let steps = lists.lists.iter().map(|l| l.len() as u64).sum();
        return Leaders {
            leaders: vec![None; partitions],
            counts: Vec::new(),
            eligible,
            cap: 0,
            floor: 0,
            short: Vec::new(),
            steps,
            searches: 0,
            version: lists.version,
        };
    }

    let (room_nodes, full_nodes): (Vec<NodeId>, Vec<NodeId>) = eligible
        .iter()
        .copied()
        .partition(|&n| !marks.is_archive_full(n));
    if full_nodes.is_empty() {
        let tier = run_tier(cluster, lists, &eligible, None);
        return Leaders {
            leaders: tier.leaders,
            counts: tier.counts,
            eligible,
            cap: tier.cap,
            floor: tier.floor,
            short: tier.short,
            steps: tier.steps,
            searches: tier.searches,
            version: lists.version,
        };
    }

    // Two-tier ranking: partitions that have at least one eligible member with
    // archive room are assigned strictly among `room_nodes`; only partitions
    // whose eligible members are all `archive_full` fall back to `full_nodes`.
    let mut tier1_mask = vec![false; partitions];
    let mut tier2_mask = vec![false; partitions];
    let mut has_tier2 = false;
    for (p, list) in lists.lists.iter().enumerate() {
        if list.iter().any(|n| room_nodes.binary_search(n).is_ok()) {
            tier1_mask[p] = true;
        } else if list.iter().any(|n| full_nodes.binary_search(n).is_ok()) {
            tier2_mask[p] = true;
            has_tier2 = true;
        }
    }

    let tier1 = run_tier(cluster, lists, &room_nodes, Some(&tier1_mask));
    let tier2 = if has_tier2 {
        run_tier(cluster, lists, &full_nodes, Some(&tier2_mask))
    } else {
        TierOutcome {
            leaders: vec![None; partitions],
            counts: vec![0; full_nodes.len()],
            cap: 0,
            floor: 0,
            short: Vec::new(),
            steps: 0,
            searches: 0,
        }
    };

    let mut leaders = vec![None; partitions];
    for p in 0..partitions {
        leaders[p] = tier1.leaders[p].or(tier2.leaders[p]);
    }
    let mut counts = vec![0u32; k];
    for (idx, &node) in room_nodes.iter().enumerate() {
        if let Ok(pos) = eligible.binary_search(&node) {
            counts[pos] = tier1.counts[idx];
        }
    }
    for (idx, &node) in full_nodes.iter().enumerate() {
        if let Ok(pos) = eligible.binary_search(&node) {
            counts[pos] = tier2.counts[idx];
        }
    }
    let cap = tier1.cap.max(tier2.cap);
    let floor = if has_tier2 && !room_nodes.is_empty() {
        tier1.floor.min(tier2.floor)
    } else if has_tier2 {
        tier2.floor
    } else {
        0
    };
    let mut short = tier1.short;
    if has_tier2 {
        short.extend(tier2.short);
    }
    short.sort_unstable();
    short.dedup();

    Leaders {
        leaders,
        counts,
        eligible,
        cap,
        floor,
        short,
        steps: tier1.steps + tier2.steps,
        searches: tier1.searches + tier2.searches,
        version: lists.version,
    }
}

struct TierOutcome {
    leaders: Vec<Option<NodeId>>,
    counts: Vec<u32>,
    cap: u32,
    floor: u32,
    short: Vec<NodeId>,
    steps: u64,
    searches: u64,
}

fn run_tier(
    cluster: u64,
    lists: &Lists,
    tier_nodes: &[NodeId],
    only: Option<&[bool]>,
) -> TierOutcome {
    let k = tier_nodes.len();
    let partitions = lists.lists.len();
    let mut steps = 0u64;
    let mut cands: Vec<Vec<u32>> = Vec::with_capacity(partitions);
    let mut present: Vec<Option<u32>> = Vec::with_capacity(partitions);
    let mut member_of: Vec<Vec<u32>> = vec![Vec::new(); k];
    for (p, list) in lists.lists.iter().enumerate() {
        if only.is_some_and(|mask| !mask[p]) {
            cands.push(Vec::new());
            present.push(None);
            continue;
        }
        steps += list.len() as u64;
        let mut c: Vec<u32> = list
            .iter()
            .filter_map(|n| tier_nodes.binary_search(n).ok().map(|i| i as u32))
            .collect();
        c.sort_unstable();
        for &i in &c {
            member_of[i as usize].push(p as u32);
        }
        present.push(
            lists.leaders[p].and_then(|l| tier_nodes.binary_search(&l).ok().map(|i| i as u32)),
        );
        cands.push(c);
    }
    let live: Vec<u32> = (0..partitions as u32)
        .filter(|&p| !cands[p as usize].is_empty())
        .collect();
    if k == 0 || live.is_empty() {
        return TierOutcome {
            leaders: vec![None; partitions],
            counts: vec![0; k],
            cap: 0,
            floor: 0,
            short: Vec::new(),
            steps,
            searches: 0,
        };
    }
    let mut order = live;
    order.sort_by_key(|&p| (order_key(cluster, p), p));
    let base = (order.len() as u64).div_ceil(k as u64) as u32;
    let floor = (order.len() / k) as u32;

    let mut run = Run {
        cluster,
        eligible: tier_nodes,
        cands: &cands,
        member_of: &member_of,
        leader: Vec::new(),
        count: Vec::new(),
        led: Vec::new(),
        reached: Vec::new(),
        steps: 0,
        searches: 0,
    };
    let cap = run.assign(&order, &present, base);
    if cap > base {
        let again = run.assign(&order, &present, cap);
        debug_assert_eq!(again, cap);
    }
    let short = run.floor(floor);
    let Run {
        leader,
        count,
        steps: run_steps,
        searches,
        ..
    } = run;
    TierOutcome {
        leaders: leader
            .iter()
            .map(|l| l.map(|i| tier_nodes[i as usize]))
            .collect(),
        short: short.into_iter().map(|i| tier_nodes[i as usize]).collect(),
        counts: count,
        cap,
        floor,
        steps: steps + run_steps,
        searches,
    }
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
    /// The nodes the last failed search reached, by place.
    reached: Vec<bool>,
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
        for (j, &p) in rest.iter().enumerate() {
            if self.augment(p, cap) {
                continue;
            }
            cap = self.raised(&rest[j + 1..], cap);
            let best = self.pick(p, cap);
            self.set(p, best.expect("a live partition has an eligible member"));
        }
        cap
    }

    /// The cap after a failed search for a partition: at least one more,
    /// and at least what the nodes the search reached must carry.
    ///
    /// The search reached a set `S` of nodes, each at the cap, and every
    /// partition they lead has all its eligible members in `S`. Those
    /// partitions, the one searched for and those still to come whose
    /// members all lie in `S` can be led only by `S`, so no cap below their
    /// number over `|S|` can hold them. The cap these jumps end at is still
    /// the least the lists allow, as each is at most that, and the answer
    /// comes from the run again at the final cap, so it is the same as
    /// raising by one each time.
    fn raised(&mut self, still: &[u32], cap: u32) -> u32 {
        let in_s = &self.reached;
        let size = in_s.iter().filter(|&&r| r).count() as u64;
        let mut demand: u64 = 1
            + (0..in_s.len())
                .filter(|&i| in_s[i])
                .map(|i| u64::from(self.count[i]))
                .sum::<u64>();
        for &q in still {
            let c = &self.cands[q as usize];
            self.steps += c.len() as u64;
            if c.iter().all(|&i| in_s[i as usize]) {
                demand += 1;
            }
        }
        let least = demand.div_ceil(size.max(1));
        (cap + 1).max(u32::try_from(least).unwrap_or(u32::MAX))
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
            self.reached = via.iter().map(Option::is_some).collect();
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

/// Why [`plan_drain_transfers`] could not build a drain plan.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DrainPlanError {
    /// `drain_node` is not a valid fleet node identifier (`u16::MAX`).
    InvalidNode {
        /// The rejected node identifier.
        node: NodeId,
    },
    /// One or more partitions led by `drain_node` have no replacement member.
    UndrainablePartitions {
        /// The node being drained.
        drain_node: NodeId,
        /// The partitions that have no other member to take leadership.
        partitions: Vec<u32>,
    },
}

impl std::fmt::Display for DrainPlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DrainPlanError::InvalidNode { node } => {
                write!(f, "invalid node id {node}")
            }
            DrainPlanError::UndrainablePartitions {
                drain_node,
                partitions,
            } => {
                if let [p] = partitions.as_slice() {
                    write!(
                        f,
                        "cannot drain node {drain_node} off partition {p}: partition has no other member"
                    )
                } else {
                    write!(
                        f,
                        "cannot drain node {drain_node} off partitions {partitions:?}: no other member"
                    )
                }
            }
        }
    }
}

impl std::error::Error for DrainPlanError {}

/// Plans leadership transfers to move each partition onto its
/// [`preferred_leaders`] choice.
///
/// Partitions without a known current primary or without an eligible preferred
/// leader are omitted because leadership transfer must be initiated on the
/// partition's active primary.
pub fn plan_leader_transfers(
    cluster_id: u64,
    lists: &Lists,
    marks: &Marks,
    current_primaries: &[Option<NodeId>],
) -> Vec<(u32, NodeId)> {
    let mut seeded = lists.clone();
    for p in 0..seeded.partitions() {
        let cur = current_primaries.get(p as usize).copied().flatten();
        let valid = cur.filter(|node| seeded.members(p).contains(node));
        let _ = seeded.set_leader(p, valid);
    }
    let chosen = preferred_leaders(cluster_id, &seeded, marks);
    let mut plan = Vec::new();
    for p in 0..seeded.partitions() {
        let Some(cur) = current_primaries
            .get(p as usize)
            .copied()
            .flatten()
            .filter(|node| seeded.members(p).contains(node))
        else {
            continue;
        };
        if let Some(target) = chosen.get(p)
            && target != cur
        {
            plan.push((p, target));
        }
    }
    plan
}

/// Plans leadership transfers to drain `drain_node` so it leads zero
/// partitions, preferring [`preferred_leaders`] and falling back to the
/// least-loaded other member when every remaining member is excluded by marks.
///
/// Returns [`DrainPlanError::InvalidNode`] if `drain_node` is `u16::MAX`, or
/// [`DrainPlanError::UndrainablePartitions`] if any partition currently led by
/// `drain_node` has no other member.
pub fn plan_drain_transfers(
    cluster_id: u64,
    lists: &Lists,
    marks: &Marks,
    drain_node: NodeId,
    current_primaries: &[Option<NodeId>],
) -> Result<Vec<(u32, NodeId)>, DrainPlanError> {
    let mut drain_marks = marks.clone();
    let (version, counter, caught_up, archive_full, unheard) = match drain_marks.get(drain_node) {
        Some(prev) => (
            prev.version().saturating_add(1),
            prev.counter().saturating_add(1),
            prev.caught_up(),
            prev.archive_full(),
            prev.unheard().to_vec(),
        ),
        None => (1, 1, true, false, Vec::new()),
    };
    let entry = NodeEntry::new(drain_node, version, counter, true, caught_up, unheard)
        .map_err(|_| DrainPlanError::InvalidNode { node: drain_node })?;
    drain_marks.insert(entry.with_archive_full(archive_full));

    let mut seeded = lists.clone();
    let mut load: BTreeMap<NodeId, u32> = BTreeMap::new();
    for p in 0..seeded.partitions() {
        let cur = current_primaries
            .get(p as usize)
            .copied()
            .flatten()
            .filter(|node| seeded.members(p).contains(node));
        let _ = seeded.set_leader(p, cur);
        if let Some(node) = cur
            && node != drain_node
        {
            *load.entry(node).or_insert(0) += 1;
        }
    }

    let chosen = preferred_leaders(cluster_id, &seeded, &drain_marks);
    let down: BTreeSet<NodeId> = drain_marks.down(&seeded).into_iter().collect();
    let mut transfers = Vec::new();
    let mut undrainable = Vec::new();
    for p in 0..seeded.partitions() {
        if current_primaries.get(p as usize).copied().flatten() != Some(drain_node) {
            continue;
        }
        let members = seeded.members(p);
        if !members.contains(&drain_node) {
            continue;
        }
        let target = chosen
            .get(p)
            .filter(|&t| t != drain_node && members.contains(&t))
            .or_else(|| {
                members
                    .iter()
                    .copied()
                    .filter(|&m| m != drain_node)
                    .min_by_key(|&m| {
                        (
                            u8::from(down.contains(&m)),
                            u8::from(drain_marks.get(m).is_some_and(|e| !e.caught_up())),
                            u8::from(drain_marks.get(m).is_some_and(NodeEntry::draining)),
                            u8::from(drain_marks.get(m).is_some_and(NodeEntry::archive_full)),
                            load.get(&m).copied().unwrap_or(0),
                            m,
                        )
                    })
            });
        match target {
            Some(node) => {
                *load.entry(node).or_insert(0) += 1;
                transfers.push((p, node));
            }
            None => undrainable.push(p),
        }
    }
    if !undrainable.is_empty() {
        return Err(DrainPlanError::UndrainablePartitions {
            drain_node,
            partitions: undrainable,
        });
    }
    Ok(transfers)
}
