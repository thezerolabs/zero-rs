//! The planner: the moves that empty nodes and even the replicas, and the
//! leaders after them.

use std::collections::{BTreeMap, BTreeSet};

use super::{Leaders, Lists, Marks, NodeId, PlacementError, is_node, preferred_leaders};

/// One replica's move: `from` leaves partition `partition` and `to` joins it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Move {
    /// The partition.
    pub partition: u32,
    /// The member that leaves.
    pub from: NodeId,
    /// The node that joins.
    pub to: NodeId,
}

/// Why a plan stopped short.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlanStop {
    /// A replica on a node to be emptied found no node to go to without
    /// cutting the sharing graph.
    Without {
        /// The partition.
        partition: u32,
        /// The node to be emptied.
        node: NodeId,
    },
    /// The most loaded node holds two or more above the least, and no move
    /// off it to a node at least two below keeps the graph whole.
    Uneven {
        /// The node.
        node: NodeId,
        /// What it holds.
        held: u32,
    },
    /// No node is left to place replicas on: none is named, or every node
    /// named is to be emptied, down or draining.
    NoNodes,
}

/// A plan: the moves in order, the lists after them, and the preferred
/// leaders of those lists.
#[derive(Clone, Debug)]
pub struct Plan {
    moves: Vec<Move>,
    lists: Lists,
    leaders: Leaders,
    stop: Option<PlanStop>,
}

impl Plan {
    /// The moves, in the order they are to be made.
    pub fn moves(&self) -> &[Move] {
        &self.moves
    }

    /// The lists once every move is made.
    pub fn lists(&self) -> &Lists {
        &self.lists
    }

    /// The preferred leaders of those lists.
    pub fn leaders(&self) -> &Leaders {
        &self.leaders
    }

    /// Why the plan stopped short, if it did.
    pub fn stop(&self) -> Option<&PlanStop> {
        self.stop.as_ref()
    }
}

/// The moves that empty the nodes in `without` and then even the replicas
/// over the rest of the fleet, and the preferred leaders after them.
///
/// The fleet is `fleet` with every node the lists name. No move leaves more
/// parts of the sharing graph (the nodes that hold a replica, with an edge
/// where two share a partition) than there were: on a connected graph no
/// move cuts it; on one already in parts a move may split a part while it
/// joins another, as the count stays.
///
/// A node the marks show [down](Marks::down) or draining takes no replica:
/// neither phase moves one to it, and the evening neither fills nor relieves
/// it. To empty one, name it in `without`.
///
/// 1. Each replica on a node in `without`, by partition, goes to the least
///    loaded node that may take one and lacks the partition, the lower node
///    on a tie, or the next least loaded where that one would cut the graph.
/// 2. Then, while the most loaded node holds two or more above the least,
///    one replica moves from the first to the second: of a partition the
///    first does not lead if it can, then the lowest. If none can move, the
///    next least loaded node still two or more below is tried, then the next
///    most loaded node; if none, the plan stops.
/// 3. The leaders are [`preferred_leaders`] over the planned lists, with the
///    present leaders that are still members.
///
/// Refused: fewer nodes outside `without` than the longest list, or node
/// 65,535 in `fleet` or `without`. With no node left to take a replica, the
/// plan makes no move and stops with [`PlanStop::NoNodes`].
pub fn plan(
    cluster: u64,
    lists: &Lists,
    fleet: &[NodeId],
    without: &[NodeId],
    marks: &Marks,
) -> Result<Plan, PlacementError> {
    if fleet.iter().chain(without).any(|&n| !is_node(n)) {
        return Err(PlacementError::Invalid("node 65,535"));
    }
    let without: BTreeSet<NodeId> = without.iter().copied().collect();
    let mut all: BTreeSet<NodeId> = fleet.iter().copied().collect();
    all.extend(lists.lists.iter().flatten().copied());
    let targets: Vec<NodeId> = all
        .iter()
        .copied()
        .filter(|n| !without.contains(n))
        .collect();
    let longest = lists.lists.iter().map(Vec::len).max().unwrap_or(0);
    if targets.len() < longest {
        return Err(PlacementError::Invalid(
            "fewer nodes to hold replicas than the longest list",
        ));
    }
    // The nodes that may take a replica.
    let down: BTreeSet<NodeId> = marks.down(lists).into_iter().collect();
    let targets: Vec<NodeId> = targets
        .into_iter()
        .filter(|n| !down.contains(n) && !marks.get(*n).is_some_and(|e| e.draining()))
        .collect();
    if targets.is_empty() {
        return Ok(Plan {
            moves: Vec::new(),
            lists: lists.clone(),
            leaders: preferred_leaders(cluster, lists, marks),
            stop: Some(PlanStop::NoNodes),
        });
    }
    let mut state = State::new(lists.clone(), &all);
    let mut moves = Vec::new();
    let mut stop = None;

    // Phase 1: empty the nodes in `without`.
    'empty: for p in 0..lists.partitions() {
        let on: Vec<NodeId> = state
            .lists
            .members(p)
            .iter()
            .copied()
            .filter(|n| without.contains(n))
            .collect();
        for from in on {
            let mut choices: Vec<NodeId> = targets
                .iter()
                .copied()
                .filter(|n| !state.lists.members(p).contains(n))
                .collect();
            choices.sort_by_key(|&n| (state.held(n), n));
            let now = state.parts(None);
            match choices
                .into_iter()
                .find(|&to| state.parts(Some((p, from, to))) <= now)
            {
                Some(to) => moves.push(state.apply(p, from, to)),
                None => {
                    stop = Some(PlanStop::Without {
                        partition: p,
                        node: from,
                    });
                    break 'empty;
                }
            }
        }
    }

    // Phase 2: even the replicas.
    if stop.is_none() {
        stop = even(&mut state, &targets, &mut moves);
    }

    let leaders = preferred_leaders(cluster, &state.lists, marks);
    Ok(Plan {
        moves,
        lists: state.lists,
        leaders,
        stop,
    })
}

/// Moves one replica at a time from the most loaded node to the least until
/// no two differ by more than one; returns why it stopped short, if it did.
fn even(state: &mut State, targets: &[NodeId], moves: &mut Vec<Move>) -> Option<PlanStop> {
    loop {
        let mut by_load: Vec<NodeId> = targets.to_vec();
        by_load.sort_by_key(|&n| (state.held(n), n));
        let Some(&first) = by_load.first() else {
            return Some(PlanStop::NoNodes);
        };
        let least = state.held(first);
        let mut heavy: Vec<NodeId> = by_load
            .iter()
            .copied()
            .filter(|&n| state.held(n) >= least + 2)
            .collect();
        if heavy.is_empty() {
            return None;
        }
        heavy.sort_by_key(|&n| (std::cmp::Reverse(state.held(n)), n));
        let now = state.parts(None);
        let mut moved = None;
        'find: for &h in &heavy {
            for &l in by_load
                .iter()
                .filter(|&&l| state.held(l) + 2 <= state.held(h))
            {
                let mut parts: Vec<u32> = (0..state.lists.partitions())
                    .filter(|&p| {
                        let m = state.lists.members(p);
                        m.contains(&h) && !m.contains(&l)
                    })
                    .collect();
                parts.sort_by_key(|&p| (state.lists.leader(p) == Some(h), p));
                if let Some(p) = parts
                    .into_iter()
                    .find(|&p| state.parts(Some((p, h, l))) <= now)
                {
                    moved = Some((p, h, l));
                    break 'find;
                }
            }
        }
        match moved {
            Some((p, h, l)) => moves.push(state.apply(p, h, l)),
            None => {
                let h = heavy[0];
                return Some(PlanStop::Uneven {
                    node: h,
                    held: state.held(h),
                });
            }
        }
    }
}

/// The lists as planned so far, and what each node holds.
struct State {
    lists: Lists,
    held: BTreeMap<NodeId, u32>,
    /// Each node's place, for the union-find.
    place: BTreeMap<NodeId, usize>,
}

impl State {
    fn new(lists: Lists, all: &BTreeSet<NodeId>) -> State {
        let mut held: BTreeMap<NodeId, u32> = all.iter().map(|&n| (n, 0)).collect();
        for &n in lists.lists.iter().flatten() {
            *held.entry(n).or_insert(0) += 1;
        }
        let place = all.iter().enumerate().map(|(i, &n)| (n, i)).collect();
        State { lists, held, place }
    }

    fn held(&self, node: NodeId) -> u32 {
        self.held.get(&node).copied().unwrap_or(0)
    }

    /// Makes the move: `from` leaves `p` and `to` takes its place in the
    /// list. A leader that leaves is forgotten.
    fn apply(&mut self, p: u32, from: NodeId, to: NodeId) -> Move {
        let mut list = self.lists.members(p).to_vec();
        if let Some(at) = list.iter().position(|&n| n == from) {
            list[at] = to;
        }
        self.lists
            .set(p, list)
            .expect("a move keeps a list's nodes distinct");
        if let Some(h) = self.held.get_mut(&from) {
            *h -= 1;
        }
        *self.held.entry(to).or_insert(0) += 1;
        Move {
            partition: p,
            from,
            to,
        }
    }

    /// The parts of the sharing graph, with the move made if one is given. A
    /// move is planned only if it leaves no more parts than there are.
    fn parts(&self, change: Option<(u32, NodeId, NodeId)>) -> usize {
        let n = self.place.len();
        let mut parent: Vec<usize> = (0..n).collect();
        let mut holds = vec![false; n];
        fn find(parent: &mut [usize], mut x: usize) -> usize {
            while parent[x] != x {
                parent[x] = parent[parent[x]];
                x = parent[x];
            }
            x
        }
        for (p, list) in self.lists.lists.iter().enumerate() {
            let mut first = None;
            for &node in list {
                let node = match change {
                    Some((q, from, to)) if q as usize == p && node == from => to,
                    _ => node,
                };
                let i = self.place[&node];
                holds[i] = true;
                match first {
                    None => first = Some(i),
                    Some(f) => {
                        let (a, b) = (find(&mut parent, f), find(&mut parent, i));
                        parent[a] = b;
                    }
                }
            }
        }
        (0..n)
            .filter(|&i| holds[i] && find(&mut parent, i) == i)
            .count()
    }
}
