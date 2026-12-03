//! A client's routes: what it knows of each partition's members and leader,
//! and where its next request goes.

use std::collections::BTreeMap;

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
    last_failed: Option<NodeId>,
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
#[derive(Clone, Debug)]
pub struct Routes {
    partitions: u32,
    seeds: Vec<String>,
    seed: usize,
    known: BTreeMap<u32, Known>,
    book: BTreeMap<NodeId, String>,
    answered: Option<String>,
    max_hops: u32,
}

impl Routes {
    /// No routes, for a fleet of `partitions`, with `seeds` to start from.
    pub fn new(partitions: u32, seeds: Vec<String>) -> Routes {
        Routes {
            partitions,
            seeds,
            seed: 0,
            known: BTreeMap::new(),
            book: BTreeMap::new(),
            answered: None,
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
        let replace = match &known.route {
            None => true,
            Some(r) if own && !r.own && r.failed => true,
            Some(r) if !own && r.own && !r.failed => false,
            Some(r) => (entry.count(), entry.epoch(), entry.view()) >= r.rank(),
        };
        if replace {
            known.route = Some(Route::from_entry(entry, own));
        }
        for m in entry.members() {
            if let Some(a) = m.address(USE_CLIENT) {
                if replace {
                    self.book.insert(m.node(), a.to_owned());
                } else {
                    self.book.entry(m.node()).or_insert_with(|| a.to_owned());
                }
            }
        }
    }

    /// Takes a refusal of a request for `p` by `from`, with the entry it
    /// named (`own` if `from` is a member and named its own). Returns the
    /// node to try next, if the entry names a leader other than `from`.
    ///
    /// A route that names `from`, refused by it as no member, has failed:
    /// before the entry is learned, and after, if the entry is the same
    /// wrong one, so that the next own answer replaces it. A route whose
    /// leader refused is left with no leader: `from` does not lead at that
    /// rank.
    pub fn refused(
        &mut self,
        p: u32,
        from: NodeId,
        _addr: &str,
        entry: Option<&Entry>,
        own: bool,
    ) -> Option<NodeId> {
        if p >= self.partitions {
            return None;
        }
        let known = self.known.entry(p).or_default();
        known.last_failed = Some(from);
        Self::refused_by(&mut known.route, from, own);
        if let Some(e) = entry {
            self.learn(e, own);
            let known = self.known.entry(p).or_default();
            Self::refused_by(&mut known.route, from, own);
        }
        entry.and_then(Entry::leader).filter(|&l| l != from)
    }

    /// Marks what a refusal by `from` shows of `route`: failed if `from`
    /// refused as no member and the route names it; no leader if it named
    /// `from` as leader.
    fn refused_by(route: &mut Option<Route>, from: NodeId, own: bool) {
        if let Some(r) = route {
            if !own && r.names(from) {
                r.failed = true;
            }
            if r.leader == Some(from) {
                r.leader = None;
            }
        }
    }

    /// Takes a failure to reach a node for `p`: `node` if the request went to
    /// one the route names, none if it went to the address that last
    /// answered or to a seed. With none, the last answered address is
    /// forgotten if there is one, as [`Routes::target`] tries it before the
    /// seeds; else the next seed is taken.
    pub fn failed(&mut self, p: u32, node: Option<NodeId>, _addr: &str) {
        let Some(node) = node else {
            if self.answered.take().is_none() && !self.seeds.is_empty() {
                self.seed = (self.seed + 1) % self.seeds.len();
            }
            return;
        };
        if let Some(known) = self.known.get_mut(&p) {
            known.last_failed = Some(node);
            if let Some(r) = &mut known.route {
                if r.leader == Some(node) {
                    r.stale = true;
                }
                if r.names(node) {
                    r.failed = true;
                }
            }
        }
    }

    /// Takes an answer for `p` from the address `addr`: from `node`, the
    /// leader, if the reply carried a position.
    pub fn answered(&mut self, p: u32, node: Option<NodeId>, addr: &str) {
        self.answered = Some(addr.to_owned());
        let Some(node) = node else {
            return;
        };
        self.book.insert(node, addr.to_owned());
        if let Some(known) = self.known.get_mut(&p) {
            if known.last_failed == Some(node) {
                known.last_failed = None;
            }
            if let Some(r) = &mut known.route {
                r.leader = Some(node);
                r.stale = false;
            }
        }
    }

    /// Where the next request for `p` goes: the route's leader if it has an
    /// address and is not stale; else a member of the route with an address,
    /// starting after the last that failed; else the address that last
    /// answered anything; else the seeds in turn.
    pub fn target(&self, p: u32) -> Target<'_> {
        if let Some(known) = self.known.get(&p)
            && let Some(r) = &known.route
        {
            if let Some(l) = r.leader
                && !r.stale
                && let Some(a) = self.address(l)
            {
                return Target::Leader(l, a);
            }
            let n = r.members.len();
            let after = known
                .last_failed
                .and_then(|f| r.members.iter().position(|&m| m == f))
                .map_or(0, |i| i + 1);
            for j in 0..n {
                let m = r.members[(after + j) % n];
                if Some(m) == known.last_failed {
                    continue;
                }
                if let Some(a) = self.address(m) {
                    return Target::Member(m, a);
                }
            }
        }
        if let Some(a) = &self.answered {
            return Target::Answered(a);
        }
        match self.seeds.get(self.seed) {
            Some(a) => Target::Seed(a),
            None => Target::Nowhere,
        }
    }
}
