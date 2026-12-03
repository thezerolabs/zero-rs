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
        todo!()
    }

    /// The epoch of the entry it was learned from.
    pub fn epoch(&self) -> u64 {
        todo!()
    }

    /// The view of the entry it was learned from.
    pub fn view(&self) -> Option<u64> {
        todo!()
    }

    /// The leader, if one is known.
    pub fn leader(&self) -> Option<NodeId> {
        todo!()
    }

    /// The members.
    pub fn members(&self) -> &[NodeId] {
        todo!()
    }

    /// Whether it was learned from a member's own answer, not a table's.
    pub fn own(&self) -> bool {
        todo!()
    }

    /// Whether a node it names has failed or refused as no member.
    pub fn failed(&self) -> bool {
        todo!()
    }

    /// Whether its leader has failed since it was learned or last answered.
    pub fn stale(&self) -> bool {
        todo!()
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
        todo!()
    }

    /// The routes with another hop bound.
    pub fn with_max_hops(mut self, max_hops: u32) -> Routes {
        todo!()
    }

    /// The most refusals a request follows: [`MAX_HOPS`] unless set.
    pub fn max_hops(&self) -> u32 {
        todo!()
    }

    /// Partition `p`'s route, if one is known.
    pub fn route(&self, p: u32) -> Option<&Route> {
        todo!()
    }

    /// The client address of `node`, if one is known.
    pub fn address(&self, node: NodeId) -> Option<&str> {
        todo!()
    }

    /// Learns from an entry, `own` if a member gave it of its own replica.
    pub fn learn(&mut self, entry: &Entry, own: bool) {
        todo!()
    }

    /// Takes a refusal of a request for `p` by `from`, with the entry it
    /// named (`own` if `from` is a member and named its own). Returns the
    /// node to try next, if the entry names a leader other than `from`.
    ///
    /// A route that named `from`, refused by it as no member, has failed. A
    /// route whose leader refused is left with no leader: `from` does not
    /// lead at that rank.
    pub fn refused(
        &mut self,
        p: u32,
        from: NodeId,
        entry: Option<&Entry>,
        own: bool,
    ) -> Option<NodeId> {
        todo!()
    }

    /// Takes a failure to reach a node for `p`: `node` if the request went to
    /// one the route names, none if it went to a seed or an answered address.
    pub fn failed(&mut self, p: u32, node: Option<NodeId>) {
        todo!()
    }

    /// Takes an answer for `p` from the address `addr`: from `node`, the
    /// leader, if the reply carried a position.
    pub fn answered(&mut self, p: u32, node: Option<NodeId>, addr: &str) {
        todo!()
    }

    /// Where the next request for `p` goes: the route's leader if it has an
    /// address and is not stale; else a member of the route with an address,
    /// starting after the last that failed; else the address that last
    /// answered anything; else the seeds in turn.
    pub fn target(&self, p: u32) -> Target<'_> {
        todo!()
    }
}
