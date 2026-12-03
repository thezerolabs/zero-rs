//! The ring: the placement a fleet is formatted with.

use super::{MAX_MEMBERS, MAX_PARTITIONS, NodeId, PlacementError, is_node};

/// The members of each of `partitions` partitions, `replicas` each, over
/// `nodes`: each list is `replicas` consecutive nodes of the nodes sorted,
/// starting at the partition's primary.
///
/// With `n` nodes, `q = partitions / n` and `e = partitions % n`, the first
/// `q n` partitions start at `p mod n`, and the last `e` start at
/// `floor(j n / e)` for `j` from 0, spread evenly round the ring rather than
/// bunched at its start. When `partitions < n` and the spread would leave
/// gaps of `replicas` or more between starts, partition `p` starts at
/// `p (replicas - 1)` instead, so each list shares a node with the next.
///
/// What it gives:
/// - each node is the first of `floor(P / n)` or `ceil(P / n)` lists;
/// - each node holds `floor(P R / n)` or `ceil(P R / n)` replicas when
///   `P >= n`, `R = 1`, `ceil(n / P) <= R - 1` or `n <= P (R - 1) + 1`;
///   otherwise at most 2, since no connected placement then reaches every
///   node;
/// - for `R >= 2`, the nodes that hold a replica form one connected graph,
///   with an edge where two share a partition.
///
/// Refused: no nodes; no partitions or more than [`MAX_PARTITIONS`]; no
/// replicas, more than [`MAX_MEMBERS`], or more than nodes; a node twice or
/// node 65,535.
pub fn ring(
    nodes: &[NodeId],
    partitions: u32,
    replicas: usize,
) -> Result<Vec<Vec<NodeId>>, PlacementError> {
    todo!()
}
