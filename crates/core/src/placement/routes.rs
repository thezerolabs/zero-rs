//! A client's routes: what it knows of each partition's members and leader,
//! and where its next request goes.

use std::collections::{BTreeMap, BTreeSet};

use super::{Entry, NodeId, USE_CLIENT};

/// The most refusals a request follows before it fails: 3.
pub const MAX_HOPS: u32 = 3;

/// What a client knows of one partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    count: u64,
    epoch: u64,
    view: Option<u64>,
    leader: Option<NodeId>,
    members: Vec<NodeId>,
    own: bool,
    failed: bool,
    stale: bool,
}

impl Route {
    fn from_entry(entry: &Entry, own: bool) -> Route {
        Route {
            count: entry.count(),
            epoch: entry.epoch(),
            view: entry.view(),
            leader: entry.leader(),
            members: entry.members().iter().map(|m| m.node()).collect(),
            own,
            failed: false,
            stale: false,
        }
    }

    fn rank(&self) -> (u64, u64, Option<u64>) {
        (self.count, self.epoch, self.view)
    }

    fn names(&self, node: NodeId) -> bool {
        self.leader == Some(node) || self.members.contains(&node)
    }

    /// The count of the entry it was learned from.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The epoch of the entry it was learned from.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The view of the entry it was learned from.
    pub fn view(&self) -> Option<u64> {
        self.view
    }

    /// The leader, if one is known.
    pub fn leader(&self) -> Option<NodeId> {
        self.leader
    }

    /// The members.
    pub fn members(&self) -> &[NodeId] {
        &self.members
    }

    /// Whether it was learned from a member's own answer, not a table's.
    pub fn own(&self) -> bool {
        self.own
    }

    /// Whether a node it names has failed or refused as no member.
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// Whether its leader has failed since it was learned or last answered.
    pub fn stale(&self) -> bool {
        self.stale
    }
}

/// Where a client sends its next request for a partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Target<'a> {
    /// The route's leader, at this address.
    Leader(NodeId, &'a str),
    /// A member of the route, at this address.
    Member(NodeId, &'a str),
    /// The address that last answered anything.
    Answered(&'a str),
    /// A seed.
    Seed(&'a str),
    /// Nowhere: no route, no answer and no seeds.
    Nowhere,
}

#[derive(Clone, Debug, Default)]
struct Known {
    route: Option<Route>,
    /// The members of the route tried since the set last cleared, by place
    /// in its list: each failed, or refused and does not lead.
    tried: u16,
    /// The lap of the seeds the set was made in; a set of an older lap is
    /// empty.
    lap: u64,
}

impl Known {
    /// The tried set, as of lap `lap`.
    fn tried(&self, lap: u64) -> u16 {
        if self.lap == lap { self.tried } else { 0 }
    }

    /// Whether `node`, a member of the route, has been tried.
    fn is_tried(&self, lap: u64, node: NodeId) -> bool {
        self.place(node)
            .is_some_and(|i| self.tried(lap) & (1 << i) != 0)
    }

    /// Marks `node` tried, if it is a member of the route.
    fn mark(&mut self, lap: u64, node: NodeId) {
        if self.lap != lap {
            self.tried = 0;
            self.lap = lap;
        }
        if let Some(i) = self.place(node) {
            self.tried |= 1 << i;
        }
    }

    fn place(&self, node: NodeId) -> Option<usize> {
        self.route.as_ref()?.members.iter().position(|&m| m == node)
    }
}

/// A client's routes to a fleet's partitions.
///
/// A route is learned from an entry: a member's own answer or refusal, or a
/// table's, relayed by a node that holds no replica of the partition. Routes
/// rank by count, epoch and view, and at equal rank the later wins. Two rules
/// stand above the rank: a relayed entry does not replace an own route that
/// has not failed, and an own entry replaces a failed relayed route
/// whatever its rank, so a wrong table entry, however high, costs a client
/// one failure and no more.
///
/// Each route keeps the members tried since an answer: those that failed,
/// and those that refused and do not lead. A request goes to each member at
/// most once before it goes to the address that last answered and then to
/// the seeds, in turn. The set clears on an answer, on an entry that ranks
/// higher or names other members, and after each full round of the seeds,
/// so that members that have come back are tried again; a client with no
/// seeds and no answered address starts again once every member is tried.
///
/// The address book holds each node's client address. A route that an own
/// entry gives overwrites the addresses of its members; any other entry only
/// fills gaps, and an answer overwrites the address it came from. An address
/// [barred](Routes::bar) is never a target again.
#[derive(Clone, Debug)]
pub struct Routes {
    partitions: u32,
    seeds: Vec<String>,
    seed: usize,
    /// Full rounds of the seeds so far.
    lap: u64,
    known: BTreeMap<u32, Known>,
    book: BTreeMap<NodeId, String>,
    answered: Option<String>,
    barred: BTreeSet<String>,
    max_hops: u32,
}

impl Routes {
    /// No routes, for a fleet of `partitions`, with `seeds` to start from.
    pub fn new(partitions: u32, seeds: Vec<String>) -> Routes {
        Routes {
            partitions,
            seeds,
            seed: 0,
            lap: 0,
            known: BTreeMap::new(),
            book: BTreeMap::new(),
            answered: None,
            barred: BTreeSet::new(),
            max_hops: MAX_HOPS,
        }
    }

    /// The routes with another hop bound.
    pub fn with_max_hops(mut self, max_hops: u32) -> Routes {
        self.max_hops = max_hops;
        self
    }

    /// The most refusals a request follows: [`MAX_HOPS`] unless set.
    pub fn max_hops(&self) -> u32 {
        self.max_hops
    }

    /// Partition `p`'s route, if one is known.
    pub fn route(&self, p: u32) -> Option<&Route> {
        self.known.get(&p)?.route.as_ref()
    }

    /// The client address of `node`, if one is known.
    pub fn address(&self, node: NodeId) -> Option<&str> {
        self.book.get(&node).map(String::as_str)
    }

    /// Learns from an entry, `own` if a member gave it of its own replica.
    pub fn learn(&mut self, entry: &Entry, own: bool) {
        let p = entry.partition();
        if p >= self.partitions {
            return;
        }
        let known = self.known.entry(p).or_default();
        let rank = (entry.count(), entry.epoch(), entry.view());
        let replace = match &known.route {
            None => true,
            Some(r) if own && !r.own && r.failed => true,
            Some(r) if !own && r.own && !r.failed => false,
            Some(r) => rank >= r.rank(),
        };
        if replace {
            let newer = known.route.as_ref().is_none_or(|r| {
                rank > r.rank()
                    || !r
                        .members
                        .iter()
                        .copied()
                        .eq(entry.members().iter().map(|m| m.node()))
            });
            if newer {
                known.tried = 0;
            }
            known.route = Some(Route::from_entry(entry, own));
        }
        for m in entry.members() {
            if let Some(a) = m.address(USE_CLIENT) {
                if replace && own {
                    self.book.insert(m.node(), a.to_owned());
                } else {
                    self.book.entry(m.node()).or_insert_with(|| a.to_owned());
                }
            }
        }
    }

    /// Takes a refusal of a request for `p` sent to `from` at `addr`, with
    /// the entry it named (`own` if `from` is a member and named its own).
    /// Returns the node to try next: the entry's leader, if it is not `from`
    /// and has not been tried.
    ///
    /// `from`, if the route names it as a member, is tried. A route that
    /// names `from`, refused by it as no member, has failed: before the
    /// entry is learned, and after, if the entry is the same wrong one, so
    /// that the next own answer replaces it. A route whose leader refused is
    /// left with no leader: `from` does not lead at that rank. A refusal
    /// that gives no node to try, at the address that last answered or at
    /// the seed that [`Routes::target`] would choose again, moves past it as
    /// a failure there does.
    pub fn refused(
        &mut self,
        p: u32,
        from: NodeId,
        addr: &str,
        entry: Option<&Entry>,
        own: bool,
    ) -> Option<NodeId> {
        if p >= self.partitions {
            return None;
        }
        let lap = self.lap;
        Self::refused_by(self.known.entry(p).or_default(), lap, from, own);
        if let Some(e) = entry {
            self.learn(e, own);
            Self::refused_by(self.known.entry(p).or_default(), lap, from, own);
        }
        let known = &self.known[&p];
        let hop = entry
            .and_then(Entry::leader)
            .filter(|&l| l != from && !known.is_tried(lap, l));
        if hop.is_none() {
            let again =
                matches!(self.target(p), Target::Answered(a) | Target::Seed(a) if a == addr);
            if again {
                self.move_past(addr);
            }
            self.restart_if_alone(p);
        }
        hop
    }

    /// Marks what a refusal by `from` shows: `from` tried if the route names
    /// it as a member; the route failed if `from` refused as no member and
    /// the route names it; no leader if it named `from` as leader.
    fn refused_by(known: &mut Known, lap: u64, from: NodeId, own: bool) {
        known.mark(lap, from);
        if let Some(r) = &mut known.route {
            if !own && r.names(from) {
                r.failed = true;
            }
            if r.leader == Some(from) {
                r.leader = None;
            }
        }
    }

    /// Takes a failure to reach `addr` for `p`: `node` if the request went
    /// to one the route names, none if it went to the address that last
    /// answered or to a seed.
    ///
    /// With a node, it is tried, and the route's leader stale if it is that
    /// node. With none, the address is moved past: the last answered address
    /// is forgotten if it is `addr`, else the next seed is taken if `addr` is
    /// the seed in turn. A failure at an address that is neither, or that is
    /// no longer `node`'s, is old and changes nothing.
    pub fn failed(&mut self, p: u32, node: Option<NodeId>, addr: &str) {
        let Some(node) = node else {
            self.move_past(addr);
            return;
        };
        if self.address(node).is_some_and(|a| a != addr) {
            return;
        }
        let lap = self.lap;
        if let Some(known) = self.known.get_mut(&p) {
            known.mark(lap, node);
            if let Some(r) = &mut known.route {
                if r.leader == Some(node) {
                    r.stale = true;
                }
                if r.names(node) {
                    r.failed = true;
                }
            }
        }
        self.restart_if_alone(p);
    }

    /// Bars `addr`: it is never a target again, as a member's address, the
    /// last answered address or a seed. A node whose hello names another
    /// fleet is barred so.
    pub fn bar(&mut self, addr: &str) {
        if self.answered.as_deref() == Some(addr) {
            self.answered = None;
        }
        self.barred.insert(addr.to_owned());
    }

    /// The address of `node` if it is known and not barred.
    fn usable(&self, node: NodeId) -> Option<&str> {
        self.address(node).filter(|a| !self.barred.contains(*a))
    }

    /// The place of the seed in turn: the first not barred from the current
    /// one on, round the list.
    fn seed_in_turn(&self) -> Option<usize> {
        let n = self.seeds.len();
        (0..n)
            .map(|j| (self.seed + j) % n)
            .find(|&i| !self.barred.contains(&self.seeds[i]))
    }

    /// Takes an answer for `p` from the address `addr`: from `node`, the
    /// leader, if the reply carried a position. The route's tried set
    /// clears.
    pub fn answered(&mut self, p: u32, node: Option<NodeId>, addr: &str) {
        self.answered = Some(addr.to_owned());
        if let Some(known) = self.known.get_mut(&p) {
            known.tried = 0;
        }
        let Some(node) = node else {
            return;
        };
        self.book.insert(node, addr.to_owned());
        if let Some(r) = self.known.get_mut(&p).and_then(|k| k.route.as_mut()) {
            r.leader = Some(node);
            r.stale = false;
        }
    }

    /// Where the next request for `p` goes: the route's leader if it has an
    /// address, is not stale and has not been tried; else the first member
    /// of the route, in its order, with an address and not tried; else the
    /// address that last answered anything; else the seed in turn. No
    /// barred address is chosen.
    pub fn target(&self, p: u32) -> Target<'_> {
        if let Some(known) = self.known.get(&p)
            && let Some(r) = &known.route
        {
            let tried = known.tried(self.lap);
            let fresh = |i: usize| tried & (1 << i) == 0;
            if let Some(l) = r.leader
                && !r.stale
                && known.place(l).is_none_or(fresh)
                && let Some(a) = self.usable(l)
            {
                return Target::Leader(l, a);
            }
            for (i, &m) in r.members.iter().enumerate() {
                if fresh(i)
                    && let Some(a) = self.usable(m)
                {
                    return Target::Member(m, a);
                }
            }
        }
        if let Some(a) = &self.answered
            && !self.barred.contains(a)
        {
            return Target::Answered(a);
        }
        match self.seed_in_turn() {
            Some(i) => Target::Seed(&self.seeds[i]),
            None => Target::Nowhere,
        }
    }

    /// Moves past `addr` as a fallback: forgets it if it last answered, else
    /// takes the next seed if it is the seed in turn. A full round of the
    /// seeds, or forgetting the answered address when no seed is left, ends
    /// a lap.
    fn move_past(&mut self, addr: &str) {
        if self.answered.as_deref() == Some(addr) {
            self.answered = None;
            if self.seed_in_turn().is_none() {
                self.lap += 1;
            }
        } else if let Some(i) = self.seed_in_turn()
            && self.seeds[i] == addr
        {
            // The round ends where the search for the seed in turn went past
            // the last seed, or where this one is the last.
            if i < self.seed || i + 1 == self.seeds.len() {
                self.lap += 1;
            }
            self.seed = (i + 1) % self.seeds.len();
        }
    }

    /// With no answered address and no seed to fall back on, a route whose
    /// every member has been tried starts again.
    fn restart_if_alone(&mut self, p: u32) {
        if matches!(self.target(p), Target::Nowhere)
            && let Some(known) = self.known.get_mut(&p)
        {
            known.tried = 0;
        }
    }
}
