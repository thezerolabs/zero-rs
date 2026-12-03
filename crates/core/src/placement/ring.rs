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
    if nodes.is_empty() {
        return Err(PlacementError::Invalid("a ring of no nodes"));
    }
    if partitions == 0 || partitions > MAX_PARTITIONS {
        return Err(PlacementError::Invalid(
            "a count of partitions not 1 to 2^31",
        ));
    }
    if replicas == 0 || replicas > MAX_MEMBERS || replicas > nodes.len() {
        return Err(PlacementError::Invalid(
            "replicas not 1 to 15 and to the count of nodes",
        ));
    }
    let mut v = nodes.to_vec();
    v.sort_unstable();
    if v.windows(2).any(|w| w[0] == w[1]) || v.iter().any(|&n| !is_node(n)) {
        return Err(PlacementError::Invalid("a node twice, or node 65,535"));
    }
    let n = v.len() as u64;
    let big_p = u64::from(partitions);
    let r = replicas as u64;
    let full = big_p / n * n;
    let rest = big_p % n;
    // When fewer partitions than nodes, the spread must leave gaps shorter
    // than a list, or the lists would not overlap.
    let chained = big_p < n && r >= 2 && n.div_ceil(big_p) > r - 1;
    let mut out = Vec::with_capacity(partitions as usize);
    for p in 0..big_p {
        let start = if chained {
            p * (r - 1)
        } else if p < full {
            p % n
        } else {
            (p - full) * n / rest
        };
        out.push((0..r).map(|j| v[((start + j) % n) as usize]).collect());
    }
    Ok(out)
}
