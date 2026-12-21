//! Shared pure multi-node snapshot combiner for `zr-ctl move` and simulation.
//!
//! Depends only on `std` and `zr_core::placement` so `zero-rs-client` stays
//! free of `zr_runtime` and `zr_cluster` dependencies (including under
//! `--no-default-features`).

use std::collections::{BTreeMap, BTreeSet};

use zr_core::placement::{
    Change, Learner, Lists, Marks, MemberState, NodeEntry, NodeId, preferred_leaders,
};

/// One tagged network address recorded in a partition member entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedMemberAddr {
    pub use_kind: String,
    pub address: String,
}

/// One committed member entry decoded from an admin snapshot's `record.members`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedMemberEntry {
    pub node: NodeId,
    pub stint: u64,
    pub addresses: Vec<ObservedMemberAddr>,
}

impl ObservedMemberEntry {
    /// Returns the first address matching `use_kind`, if present.
    pub fn addr(&self, use_kind: &str) -> Option<&str> {
        self.addresses
            .iter()
            .find(|a| a.use_kind == use_kind)
            .map(|a| a.address.as_str())
    }
}

/// The move record attached to a learner replica on `/admin/members/<p>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservedLearnerMove {
    Replace { node: NodeId, stint: u64 },
    Add,
}

impl ObservedLearnerMove {
    /// Returns the `(node, stint)` being replaced, or `None` for an add.
    pub fn replace_target(self) -> Option<(NodeId, u64)> {
        match self {
            ObservedLearnerMove::Replace { node, stint } => Some((node, stint)),
            ObservedLearnerMove::Add => None,
        }
    }
}

/// A pending membership change reported on a primary snapshot's `pending` field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedPendingChange {
    pub change: Change,
    pub handed_out: bool,
}

/// Active partition slot snapshot observed from `/admin/members/<p>` or an
/// equivalent in-memory published snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObservedActiveSlot {
    pub partition: Option<u32>,
    pub cluster: Option<u64>,
    pub node: Option<NodeId>,
    /// True when the slot reports `role == "member"`.
    pub is_member: bool,
    /// True when the slot reports `role == "learner"`.
    pub is_learner: bool,
    /// True when the slot reports `consensus_role == "primary"`.
    pub is_primary_consensus: bool,
    pub stint: Option<u64>,
    pub leader: Option<NodeId>,
    pub leader_admin: Option<String>,
    pub epoch: Option<u32>,
    pub durable_epoch: Option<u32>,
    pub view: Option<u64>,
    pub durable_log_view: Option<u64>,
    pub settling: Option<bool>,
    pub commit: u64,
    pub held: u64,
    pub wait_reason: Option<String>,
    pub learner_move: Option<ObservedLearnerMove>,
    pub views_live: Option<bool>,
    pub sinks_live: Option<bool>,
    pub skipped_views: Option<Vec<String>>,
    /// Committed member list from `record.members`, when present.
    pub record: Option<Vec<ObservedMemberEntry>>,
    pub pending: Option<ObservedPendingChange>,
    /// Proposed `(node, stint)` pairs from `open_entry.proposed`, when present.
    pub open_entry_proposed: Option<Vec<(NodeId, u64)>>,
}

impl ObservedActiveSlot {
    /// Returns the [`Learner`] metadata if this slot is an active learner with
    /// a reported stint.
    pub fn learner(&self) -> Option<Learner> {
        if !self.is_learner {
            return None;
        }
        let stint = self.stint?;
        let record = self
            .learner_move
            .and_then(ObservedLearnerMove::replace_target);
        Some(Learner::new(stint, record))
    }

    /// Returns whether this snapshot represents the active primary for the
    /// partition (consensus role is primary and `leader == node`).
    pub fn is_primary_snap(&self) -> bool {
        self.is_primary_consensus && self.node.is_some() && self.leader == self.node
    }
}

/// Admin slot snapshot observed from one node for one partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObservedSlotSnapshot {
    /// Slot reported `state == "empty"`.
    Empty,
    /// Slot reported `state == "retired"`.
    Retired { stint: Option<u64>, forgotten: bool },
    /// Slot reported `state == "active"`.
    Active(Box<ObservedActiveSlot>),
}

impl ObservedSlotSnapshot {
    /// Returns the inner [`ObservedActiveSlot`] when this snapshot is active.
    pub fn as_active(&self) -> Option<&ObservedActiveSlot> {
        match self {
            ObservedSlotSnapshot::Active(slot) => Some(slot),
            ObservedSlotSnapshot::Empty | ObservedSlotSnapshot::Retired { .. } => None,
        }
    }
}

/// Parameters describing the move evaluated when combining snapshots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CombineMoveParams<'a> {
    pub partition: u32,
    pub expected_cluster: Option<u64>,
    pub from: NodeId,
    pub from_stint: u64,
    pub to: NodeId,
    pub cuts_graph: bool,
    pub cancel: bool,
    pub yes: bool,
    pub requested_views: &'a [String],
    pub rebuilt_views: &'a BTreeSet<String>,
}

/// Deliberate defects injected by simulation tests to confirm invariants catch
/// snapshot-combiner regressions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotCombineDefect {
    /// Omit the `view == required_view && durable_log_view == Some(required_view)`
    /// checks in [`durable_view_members`].
    AcceptStaleMemberView,
}

/// Result of combining primary, target, member, and source slot snapshots into
/// a [`MemberState`] for [`zr_core::placement::MoveStep`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CombinedMoveState {
    /// True when the target snapshot carried a newer epoch with a record and
    /// was promoted to become the effective primary snapshot.
    pub promoted_target: bool,
    /// Effective primary slot's `leader_admin`, when reported.
    pub primary_leader_admin: Option<String>,
    /// Effective primary slot's committed epoch, when reported.
    pub effective_epoch: Option<u32>,
    /// Committed member entries from the effective primary snapshot's record.
    pub members: Vec<ObservedMemberEntry>,
    /// Whether `(from, from_stint)` is absent and `to` is present in the
    /// effective primary's committed member list.
    pub committed: bool,
    /// Derived [`MemberState`] for `MoveStep`.
    pub state: MemberState,
}

/// Counts connected components of the replica sharing graph, optionally
/// substituting `(from -> to)` on `partition`.
pub fn sharing_graph_parts(lists: &Lists, change: Option<(u32, NodeId, NodeId)>) -> usize {
    let mut nodes = BTreeSet::new();
    for p in 0..lists.partitions() {
        for &n in lists.members(p) {
            nodes.insert(n);
        }
    }
    if let Some((_, _, to)) = change {
        nodes.insert(to);
    }
    let place: BTreeMap<NodeId, usize> = nodes.iter().enumerate().map(|(i, &n)| (n, i)).collect();
    let n = place.len();
    let mut parent: Vec<usize> = (0..n).collect();
    let mut holds = vec![false; n];
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }
    for p in 0..lists.partitions() {
        let mut first = None;
        for &node in lists.members(p) {
            let eff = match change {
                Some((q, from, to)) if q == p && node == from => to,
                _ => node,
            };
            let Some(&idx) = place.get(&eff) else {
                continue;
            };
            holds[idx] = true;
            match first {
                None => first = Some(idx),
                Some(f) => {
                    let (a, b) = (find(&mut parent, f), find(&mut parent, idx));
                    parent[a] = b;
                }
            }
        }
    }
    (0..n)
        .filter(|&i| holds[i] && find(&mut parent, i) == i)
        .count()
}

/// Returns whether replacing `from` with `to` on `partition` increases the
/// number of connected components in the sharing graph.
pub fn move_cuts_sharing_graph(lists: &Lists, partition: u32, from: NodeId, to: NodeId) -> bool {
    sharing_graph_parts(lists, Some((partition, from, to))) > sharing_graph_parts(lists, None)
}

/// Diffs an `open_entry.proposed` member list against `current` members to
/// derive a [`Change`]. Multi-member diffs report a non-`Replace` foreign
/// change so they never falsely match a single-member `Replace` move.
pub fn diff_open_entry_change(
    proposed: &[(NodeId, u64)],
    current: &[(NodeId, u64)],
) -> Option<Change> {
    let removed: Vec<(NodeId, u64)> = current
        .iter()
        .copied()
        .filter(|m| !proposed.contains(m))
        .collect();
    let added: Vec<(NodeId, u64)> = proposed
        .iter()
        .copied()
        .filter(|m| !current.contains(m))
        .collect();
    match (removed.as_slice(), added.as_slice()) {
        (&[from], &[to]) => Some(Change::Replace { from, to }),
        (&[], &[added_member]) => Some(Change::Add {
            node: added_member.0,
            stint: added_member.1,
        }),
        (&[removed_member], &[]) => Some(Change::Remove {
            node: removed_member.0,
            stint: removed_member.1,
        }),
        (&[], &[]) => None,
        (_, [first_added, ..]) => Some(Change::Add {
            node: first_added.0,
            stint: first_added.1,
        }),
        ([first_removed, ..], _) => Some(Change::Remove {
            node: first_removed.0,
            stint: first_removed.1,
        }),
    }
}

/// Returns whether `learner` has caught up to `primary`'s commit index with no
/// wait reason.
pub fn learner_is_caught_up(learner: &ObservedActiveSlot, primary: &ObservedActiveSlot) -> bool {
    let primary_commit = primary.commit;
    let held = learner.held;
    learner.wait_reason.is_none()
        && (primary_commit == 0 || (held > 0 && held.saturating_add(64) >= primary_commit))
}

/// Checks whether a learner's views and sinks are live (including D380
/// `skipped_views` and any caller-requested views not yet rebuilt).
pub fn learner_views_and_sinks_live(
    learner: &ObservedActiveSlot,
    partition: u32,
    to: NodeId,
    yes: bool,
    requested_views: &[String],
    rebuilt_views: &BTreeSet<String>,
) -> Result<bool, String> {
    let pending_views = !requested_views.iter().all(|v| rebuilt_views.contains(v));
    let views_live = learner.views_live;
    let sinks_live = learner.sinks_live;
    let skipped = learner.skipped_views.as_deref();
    if views_live.is_none() || sinks_live.is_none() || skipped.is_none() {
        if !yes && requested_views.is_empty() {
            return Err(format!(
                "target node {to} did not report view and sink liveness (views_live, skipped_views, \
                 sinks_live) on /admin/members/{partition}; upgrade the node or pass --views / --yes"
            ));
        }
        let v_ok = views_live.unwrap_or(true);
        let s_ok = sinks_live.unwrap_or(true);
        let sk_ok = skipped.is_none_or(<[String]>::is_empty);
        return Ok(v_ok && s_ok && sk_ok && !pending_views);
    }
    Ok(views_live == Some(true)
        && sinks_live == Some(true)
        && skipped.is_some_and(<[String]>::is_empty)
        && !pending_views)
}

/// Chooses the leadership transfer target among `members` other than `from`,
/// preferring [`preferred_leaders`] with `from` marked draining when placement
/// lists and marks are available, and falling back to the lowest staying node.
pub fn choose_transfer_target(
    cluster_id: u64,
    partition: u32,
    from: NodeId,
    members: &[NodeId],
    placement: Option<(&Lists, &Marks)>,
) -> Option<NodeId> {
    let staying: Vec<NodeId> = members.iter().copied().filter(|&n| n != from).collect();
    if staying.is_empty() {
        return None;
    }
    if let Some((orig_lists, orig_marks)) = placement {
        let mut lists = orig_lists.clone();
        let mut marks = orig_marks.clone();
        let _ = lists.set(partition, staying.clone());
        let (ver, ctr, archive_full) = marks.get(from).map_or((1, 1, false), |e| {
            (
                e.version().saturating_add(1),
                e.counter().saturating_add(1),
                e.archive_full(),
            )
        });
        if let Ok(draining) = NodeEntry::new(from, ver, ctr, true, true, Vec::new()) {
            marks.insert(draining.with_archive_full(archive_full));
        }
        let chosen = preferred_leaders(cluster_id, &lists, &marks);
        if let Some(t) = chosen.get(partition)
            && staying.contains(&t)
        {
            return Some(t);
        }
    }
    staying.into_iter().min()
}

/// Returns whether `snap` proves that the replica for `from_stint` has been
/// forgotten (empty slot, retired and marked forgotten or at another stint, or
/// active under a different stint).
pub fn slot_is_forgotten_for_stint(snap: &ObservedSlotSnapshot, from_stint: u64) -> bool {
    match snap {
        ObservedSlotSnapshot::Empty => true,
        ObservedSlotSnapshot::Retired { stint, forgotten } => {
            *forgotten || stint.is_some_and(|s| s != from_stint)
        }
        ObservedSlotSnapshot::Active(slot) => slot.stint.is_some_and(|s| s != from_stint),
    }
}

fn active_member_matches<'a>(
    snap: &'a ObservedSlotSnapshot,
    partition: u32,
    expected_cluster: Option<u64>,
    member: &ObservedMemberEntry,
) -> Option<&'a ObservedActiveSlot> {
    let slot = snap.as_active()?;
    if slot.partition != Some(partition) {
        return None;
    }
    if let Some(ec) = expected_cluster
        && slot.cluster != Some(ec)
    {
        return None;
    }
    if slot.node != Some(member.node) || !slot.is_member || slot.stint != Some(member.stint) {
        return None;
    }
    Some(slot)
}

/// Returns members in `members` whose snapshot reports an active member replica
/// matching `(partition, expected_cluster, node, stint)` with
/// `durable_epoch >= required_epoch`.
///
/// For each unique member node, `member_snaps.get(&m.node)` is consulted first;
/// if absent and `fallback_primary` is `Some`, `fallback_primary` is checked.
pub fn durable_members_for_epoch(
    partition: u32,
    expected_cluster: Option<u64>,
    required_epoch: u32,
    members: &[ObservedMemberEntry],
    member_snaps: &BTreeMap<NodeId, ObservedSlotSnapshot>,
    fallback_primary: Option<&ObservedSlotSnapshot>,
) -> Vec<NodeId> {
    let mut durable = Vec::new();
    let mut seen = BTreeSet::new();
    for m in members {
        if !seen.insert(m.node) {
            continue;
        }
        let Some(snap) = member_snaps.get(&m.node).or(fallback_primary) else {
            continue;
        };
        if let Some(slot) = active_member_matches(snap, partition, expected_cluster, m)
            && slot.durable_epoch.is_some_and(|de| de >= required_epoch)
        {
            durable.push(m.node);
        }
    }
    durable
}

#[allow(clippy::too_many_arguments)]
fn durable_view_members_inner(
    partition: u32,
    expected_cluster: Option<u64>,
    required_epoch: u32,
    required_view: u64,
    members: &[ObservedMemberEntry],
    primary_snap: &ObservedSlotSnapshot,
    member_snaps: &BTreeMap<NodeId, ObservedSlotSnapshot>,
    defect: Option<SnapshotCombineDefect>,
) -> Vec<NodeId> {
    let primary_node = primary_snap.as_active().and_then(|s| s.node);
    let accept_stale_view = defect == Some(SnapshotCombineDefect::AcceptStaleMemberView);
    let mut attested = Vec::new();
    let mut seen = BTreeSet::new();
    for m in members {
        if !seen.insert(m.node) {
            continue;
        }
        let snap = if primary_node == Some(m.node) {
            primary_snap
        } else if let Some(ms) = member_snaps.get(&m.node) {
            ms
        } else {
            continue;
        };
        let Some(slot) = active_member_matches(snap, partition, expected_cluster, m) else {
            continue;
        };
        if slot.epoch != Some(required_epoch) || slot.durable_epoch != Some(required_epoch) {
            continue;
        }
        if slot.settling != Some(false) {
            continue;
        }
        if accept_stale_view
            || (slot.view == Some(required_view) && slot.durable_log_view == Some(required_view))
        {
            attested.push(m.node);
        }
    }
    attested
}

/// Returns members in `members` whose active settled member snapshot matches
/// `(partition, expected_cluster, node, stint, required_epoch)` with
/// `durable_epoch == required_epoch`, `settling == false`, and both `view` and
/// `durable_log_view` equal to `required_view`.
///
/// Uses `primary_snap` directly for `primary_snap`'s own node and
/// `member_snaps` for all other members.
pub fn durable_view_members(
    partition: u32,
    expected_cluster: Option<u64>,
    required_epoch: u32,
    required_view: u64,
    members: &[ObservedMemberEntry],
    primary_snap: &ObservedSlotSnapshot,
    member_snaps: &BTreeMap<NodeId, ObservedSlotSnapshot>,
) -> Vec<NodeId> {
    durable_view_members_inner(
        partition,
        expected_cluster,
        required_epoch,
        required_view,
        members,
        primary_snap,
        member_snaps,
        None,
    )
}

/// Combines primary, target, member, and source slot snapshots into a
/// [`CombinedMoveState`], returning `None` if neither the primary snapshot nor
/// a promoted newer-epoch target snapshot is active with a committed record.
pub fn combine_move_snapshots(
    params: &CombineMoveParams<'_>,
    primary_snap: &ObservedSlotSnapshot,
    target_snap: Option<&ObservedSlotSnapshot>,
    member_snaps: &BTreeMap<NodeId, ObservedSlotSnapshot>,
    from_snap: Option<&ObservedSlotSnapshot>,
) -> Option<CombinedMoveState> {
    combine_move_snapshots_with_defect(
        params,
        primary_snap,
        target_snap,
        member_snaps,
        from_snap,
        None,
    )
}

/// Same as [`combine_move_snapshots`], optionally injecting a
/// [`SnapshotCombineDefect`] for simulation negative testing.
pub fn combine_move_snapshots_with_defect(
    params: &CombineMoveParams<'_>,
    primary_snap: &ObservedSlotSnapshot,
    target_snap: Option<&ObservedSlotSnapshot>,
    member_snaps: &BTreeMap<NodeId, ObservedSlotSnapshot>,
    from_snap: Option<&ObservedSlotSnapshot>,
    defect: Option<SnapshotCombineDefect>,
) -> Option<CombinedMoveState> {
    // Never combine a stale-epoch primary/seed snapshot with a newer-epoch
    // target snapshot (e.g., target already promoted from learner to member
    // between the two reads); advance to the newer snapshot so `MoveStep`
    // does not re-issue `join`.
    let primary_epoch = primary_snap.as_active().and_then(|s| s.epoch).unwrap_or(0);
    let promoted_target = target_snap
        .and_then(ObservedSlotSnapshot::as_active)
        .is_some_and(|t| t.record.is_some() && t.epoch.unwrap_or(0) > primary_epoch);
    let effective_snap = if promoted_target {
        target_snap?
    } else {
        primary_snap
    };
    let effective_active = effective_snap.as_active()?;
    let members = effective_active.record.clone()?;

    let mut ms = MemberState::default();
    ms.members = members.iter().map(|m| (m.node, m.stint)).collect();
    let is_primary_snap = effective_active.is_primary_snap();
    ms.leader = if is_primary_snap {
        effective_active.leader
    } else {
        None
    };
    ms.leader_settling = !is_primary_snap || effective_active.settling != Some(false);
    ms.cuts_graph = params.cuts_graph;
    if let Some(pending) = effective_active.pending {
        ms.change = Some(pending.change);
        ms.handed_out = pending.handed_out;
    } else if let Some(proposed) = effective_active.open_entry_proposed.as_deref()
        && let Some(ch) = diff_open_entry_change(proposed, &ms.members)
    {
        ms.change = Some(ch);
        ms.handed_out = true;
    }
    if let Some(lsnap) = target_snap.and_then(ObservedSlotSnapshot::as_active)
        && let Some(learner) = lsnap.learner()
    {
        ms.caught_up = learner_is_caught_up(lsnap, effective_active);
        ms.views_live = learner_views_and_sinks_live(
            lsnap,
            params.partition,
            params.to,
            params.yes,
            params.requested_views,
            params.rebuilt_views,
        )
        .unwrap_or(false);
        ms.learner = Some(learner);
    }

    // Before dropping a learner while `from` is still a member (on cancel
    // or timed-out `give_up`), verify a durable majority of `members` has
    // anchored the settled primary's view in its superblock.
    if (params.cancel || ms.change.is_some())
        && is_primary_snap
        && !ms.leader_settling
        && ms.learner.is_some()
        && ms.members.contains(&(params.from, params.from_stint))
        && let (Some(ep), Some(view)) = (effective_active.epoch, effective_active.view)
    {
        ms.view_durable = durable_view_members_inner(
            params.partition,
            params.expected_cluster,
            ep,
            view,
            &members,
            effective_snap,
            member_snaps,
            defect,
        );
    }

    // If `from` is no longer in `members` and `to` is in `members`, check
    // durable epoch across new members and forgotten status on `from`.
    let committed = !ms.members.contains(&(params.from, params.from_stint))
        && ms.members.iter().any(|&(n, _)| n == params.to);
    if committed {
        let ep = effective_active.epoch.unwrap_or(0);
        ms.durable = durable_members_for_epoch(
            params.partition,
            params.expected_cluster,
            ep,
            &members,
            member_snaps,
            None,
        );
        if let Some(fsnap) = from_snap {
            ms.forgotten = slot_is_forgotten_for_stint(fsnap, params.from_stint);
        }
    }

    Some(CombinedMoveState {
        promoted_target,
        primary_leader_admin: effective_active.leader_admin.clone(),
        effective_epoch: effective_active.epoch,
        members,
        committed,
        state: ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(node: NodeId, stint: u64) -> ObservedMemberEntry {
        ObservedMemberEntry {
            node,
            stint,
            addresses: vec![ObservedMemberAddr {
                use_kind: "admin".to_string(),
                address: format!("n{node}-admin"),
            }],
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn active_member_snap(
        partition: u32,
        cluster: u64,
        node: NodeId,
        stint: u64,
        epoch: u32,
        durable_epoch: u32,
        view: u64,
        durable_log_view: u64,
        settling: bool,
    ) -> ObservedSlotSnapshot {
        ObservedSlotSnapshot::Active(Box::new(ObservedActiveSlot {
            partition: Some(partition),
            cluster: Some(cluster),
            node: Some(node),
            is_member: true,
            stint: Some(stint),
            epoch: Some(epoch),
            durable_epoch: Some(durable_epoch),
            view: Some(view),
            durable_log_view: Some(durable_log_view),
            settling: Some(settling),
            ..ObservedActiveSlot::default()
        }))
    }

    #[test]
    fn stale_primary_promotes_newer_target_snapshot() {
        let requested = Vec::new();
        let rebuilt = BTreeSet::new();
        let params = CombineMoveParams {
            partition: 2,
            expected_cluster: Some(77),
            from: 0,
            from_stint: 1,
            to: 3,
            cuts_graph: false,
            cancel: false,
            yes: false,
            requested_views: &requested,
            rebuilt_views: &rebuilt,
        };

        let primary = ObservedSlotSnapshot::Active(Box::new(ObservedActiveSlot {
            partition: Some(2),
            cluster: Some(77),
            node: Some(0),
            is_member: true,
            is_primary_consensus: true,
            stint: Some(1),
            leader: Some(0),
            leader_admin: Some("n0-admin".to_string()),
            epoch: Some(2),
            durable_epoch: Some(2),
            view: Some(4),
            durable_log_view: Some(4),
            settling: Some(false),
            record: Some(vec![member(0, 1), member(1, 1), member(2, 1)]),
            pending: Some(ObservedPendingChange {
                change: Change::Replace {
                    from: (0, 1),
                    to: (3, 2),
                },
                handed_out: true,
            }),
            ..ObservedActiveSlot::default()
        }));
        let target = ObservedSlotSnapshot::Active(Box::new(ObservedActiveSlot {
            partition: Some(2),
            cluster: Some(77),
            node: Some(3),
            is_member: true,
            stint: Some(2),
            leader: Some(1),
            leader_admin: Some("n1-admin".to_string()),
            epoch: Some(3),
            durable_epoch: Some(3),
            view: Some(5),
            durable_log_view: Some(5),
            settling: Some(false),
            record: Some(vec![member(1, 1), member(2, 1), member(3, 2)]),
            ..ObservedActiveSlot::default()
        }));
        let mut member_snaps = BTreeMap::new();
        member_snaps.insert(3, target.clone());

        let combined =
            combine_move_snapshots(&params, &primary, Some(&target), &member_snaps, None).unwrap();
        assert!(combined.promoted_target);
        assert_eq!(combined.primary_leader_admin.as_deref(), Some("n1-admin"));
        assert_eq!(combined.effective_epoch, Some(3));
        assert!(combined.committed);
        assert_eq!(combined.state.members, vec![(1, 1), (2, 1), (3, 2)]);
        assert_eq!(combined.state.leader, None);
        assert!(combined.state.leader_settling);
        assert_eq!(combined.state.learner, None);
        assert_eq!(combined.state.durable, vec![3]);

        // Equal epoch must not promote the target snapshot.
        let mut equal_target = target.clone();
        if let ObservedSlotSnapshot::Active(ref mut s) = equal_target {
            s.epoch = Some(2);
        }
        let not_promoted =
            combine_move_snapshots(&params, &primary, Some(&equal_target), &member_snaps, None)
                .unwrap();
        assert!(!not_promoted.promoted_target);
        assert_eq!(not_promoted.effective_epoch, Some(2));
        assert!(!not_promoted.committed);
    }

    #[test]
    fn view_durable_rejects_stale_member_view_unless_defect_injected() {
        let requested = Vec::new();
        let rebuilt = BTreeSet::new();
        let params = CombineMoveParams {
            partition: 0,
            expected_cluster: Some(77),
            from: 0,
            from_stint: 1,
            to: 3,
            cuts_graph: false,
            cancel: true,
            yes: false,
            requested_views: &requested,
            rebuilt_views: &rebuilt,
        };

        let primary = ObservedSlotSnapshot::Active(Box::new(ObservedActiveSlot {
            partition: Some(0),
            cluster: Some(77),
            node: Some(1),
            is_member: true,
            is_primary_consensus: true,
            stint: Some(1),
            leader: Some(1),
            epoch: Some(5),
            durable_epoch: Some(5),
            view: Some(10),
            durable_log_view: Some(10),
            settling: Some(false),
            record: Some(vec![member(0, 1), member(1, 1), member(2, 1), member(4, 1)]),
            ..ObservedActiveSlot::default()
        }));
        let learner = ObservedSlotSnapshot::Active(Box::new(ObservedActiveSlot {
            partition: Some(0),
            cluster: Some(77),
            node: Some(3),
            is_learner: true,
            stint: Some(2),
            learner_move: Some(ObservedLearnerMove::Replace { node: 0, stint: 1 }),
            views_live: Some(true),
            sinks_live: Some(true),
            skipped_views: Some(Vec::new()),
            ..ObservedActiveSlot::default()
        }));
        let mut member_snaps = BTreeMap::new();
        // Node 0: stale view and stale durable_log_view.
        member_snaps.insert(0, active_member_snap(0, 77, 0, 1, 5, 5, 9, 9, false));
        // Node 2: current view, stale durable_log_view.
        member_snaps.insert(2, active_member_snap(0, 77, 2, 1, 5, 5, 10, 9, false));
        // Node 4: still settling — must be rejected even with AcceptStaleMemberView.
        member_snaps.insert(4, active_member_snap(0, 77, 4, 1, 5, 5, 10, 10, true));

        let clean =
            combine_move_snapshots(&params, &primary, Some(&learner), &member_snaps, None).unwrap();
        assert_eq!(clean.state.view_durable, vec![1]);

        let defected = combine_move_snapshots_with_defect(
            &params,
            &primary,
            Some(&learner),
            &member_snaps,
            None,
            Some(SnapshotCombineDefect::AcceptStaleMemberView),
        )
        .unwrap();
        assert_eq!(defected.state.view_durable, vec![0, 1, 2]);
    }

    #[test]
    fn d380_skipped_views_and_missing_liveness_fields() {
        let mut rebuilt = BTreeSet::new();
        let skipped = ObservedActiveSlot {
            views_live: Some(true),
            sinks_live: Some(true),
            skipped_views: Some(vec!["idx".to_string()]),
            ..ObservedActiveSlot::default()
        };
        assert_eq!(
            learner_views_and_sinks_live(&skipped, 4, 3, false, &[], &rebuilt),
            Ok(false)
        );

        let requested = vec!["idx".to_string()];
        let clean = ObservedActiveSlot {
            views_live: Some(true),
            sinks_live: Some(true),
            skipped_views: Some(Vec::new()),
            ..ObservedActiveSlot::default()
        };
        assert_eq!(
            learner_views_and_sinks_live(&clean, 4, 3, false, &requested, &rebuilt),
            Ok(false)
        );
        rebuilt.insert("idx".to_string());
        assert_eq!(
            learner_views_and_sinks_live(&clean, 4, 3, false, &requested, &rebuilt),
            Ok(true)
        );

        let missing = ObservedActiveSlot::default();
        let err = learner_views_and_sinks_live(&missing, 4, 3, false, &[], &rebuilt).unwrap_err();
        assert!(err.contains("target node 3"));
        assert!(err.contains("/admin/members/4"));
        assert_eq!(
            learner_views_and_sinks_live(&missing, 4, 3, true, &[], &rebuilt),
            Ok(true)
        );

        // Verify combine_move_snapshots propagates skipped_views as views_live = false.
        let params = CombineMoveParams {
            partition: 4,
            expected_cluster: Some(77),
            from: 0,
            from_stint: 1,
            to: 3,
            cuts_graph: false,
            cancel: false,
            yes: false,
            requested_views: &requested,
            rebuilt_views: &rebuilt,
        };
        let primary = ObservedSlotSnapshot::Active(Box::new(ObservedActiveSlot {
            partition: Some(4),
            cluster: Some(77),
            node: Some(0),
            is_member: true,
            is_primary_consensus: true,
            stint: Some(1),
            leader: Some(0),
            epoch: Some(1),
            settling: Some(false),
            record: Some(vec![member(0, 1), member(1, 1), member(2, 1)]),
            ..ObservedActiveSlot::default()
        }));
        let learner = ObservedSlotSnapshot::Active(Box::new(ObservedActiveSlot {
            is_learner: true,
            stint: Some(2),
            learner_move: Some(ObservedLearnerMove::Replace { node: 0, stint: 1 }),
            views_live: Some(true),
            sinks_live: Some(true),
            skipped_views: Some(vec!["idx".to_string()]),
            ..ObservedActiveSlot::default()
        }));
        let combined =
            combine_move_snapshots(&params, &primary, Some(&learner), &BTreeMap::new(), None)
                .unwrap();
        assert!(!combined.state.views_live);
    }

    #[test]
    fn forgotten_checks_empty_retired_and_active_stints() {
        assert!(slot_is_forgotten_for_stint(&ObservedSlotSnapshot::Empty, 5));
        assert!(!slot_is_forgotten_for_stint(
            &ObservedSlotSnapshot::Retired {
                stint: Some(5),
                forgotten: false,
            },
            5
        ));
        assert!(slot_is_forgotten_for_stint(
            &ObservedSlotSnapshot::Retired {
                stint: Some(5),
                forgotten: true,
            },
            5
        ));
        assert!(slot_is_forgotten_for_stint(
            &ObservedSlotSnapshot::Retired {
                stint: Some(6),
                forgotten: false,
            },
            5
        ));
        assert!(!slot_is_forgotten_for_stint(
            &ObservedSlotSnapshot::Retired {
                stint: None,
                forgotten: false,
            },
            5
        ));
        assert!(!slot_is_forgotten_for_stint(
            &ObservedSlotSnapshot::Active(Box::new(ObservedActiveSlot {
                stint: Some(5),
                ..ObservedActiveSlot::default()
            })),
            5
        ));
        assert!(slot_is_forgotten_for_stint(
            &ObservedSlotSnapshot::Active(Box::new(ObservedActiveSlot {
                stint: Some(6),
                ..ObservedActiveSlot::default()
            })),
            5
        ));
        assert!(!slot_is_forgotten_for_stint(
            &ObservedSlotSnapshot::Active(Box::default()),
            5
        ));

        // When not yet committed, from_snap never marks state.forgotten true.
        let requested = Vec::new();
        let rebuilt = BTreeSet::new();
        let params = CombineMoveParams {
            partition: 1,
            expected_cluster: Some(77),
            from: 0,
            from_stint: 5,
            to: 3,
            cuts_graph: false,
            cancel: false,
            yes: false,
            requested_views: &requested,
            rebuilt_views: &rebuilt,
        };
        let uncommitted_primary = ObservedSlotSnapshot::Active(Box::new(ObservedActiveSlot {
            partition: Some(1),
            cluster: Some(77),
            node: Some(0),
            is_member: true,
            is_primary_consensus: true,
            stint: Some(5),
            leader: Some(0),
            epoch: Some(2),
            settling: Some(false),
            record: Some(vec![member(0, 5), member(1, 1), member(2, 1)]),
            ..ObservedActiveSlot::default()
        }));
        let uncommitted = combine_move_snapshots(
            &params,
            &uncommitted_primary,
            None,
            &BTreeMap::new(),
            Some(&ObservedSlotSnapshot::Empty),
        )
        .unwrap();
        assert!(!uncommitted.committed);
        assert!(!uncommitted.state.forgotten);

        let committed_primary = ObservedSlotSnapshot::Active(Box::new(ObservedActiveSlot {
            partition: Some(1),
            cluster: Some(77),
            node: Some(1),
            is_member: true,
            is_primary_consensus: true,
            stint: Some(1),
            leader: Some(1),
            epoch: Some(3),
            durable_epoch: Some(3),
            settling: Some(false),
            record: Some(vec![member(1, 1), member(2, 1), member(3, 6)]),
            ..ObservedActiveSlot::default()
        }));
        let committed = combine_move_snapshots(
            &params,
            &committed_primary,
            None,
            &BTreeMap::new(),
            Some(&ObservedSlotSnapshot::Retired {
                stint: Some(5),
                forgotten: true,
            }),
        )
        .unwrap();
        assert!(committed.committed);
        assert!(committed.state.forgotten);
    }

    #[test]
    fn durable_members_for_epoch_filters_strictly() {
        let members = vec![member(0, 5), member(1, 5), member(2, 5), member(3, 5)];
        let mut snaps = BTreeMap::new();
        snaps.insert(0, active_member_snap(0, 77, 0, 5, 4, 4, 1, 1, false));
        snaps.insert(
            1,
            ObservedSlotSnapshot::Retired {
                stint: Some(5),
                forgotten: false,
            },
        );
        snaps.insert(2, active_member_snap(0, 77, 2, 6, 4, 4, 1, 1, false));
        snaps.insert(3, active_member_snap(0, 77, 3, 5, 4, 3, 1, 1, false));
        assert_eq!(
            durable_members_for_epoch(0, Some(77), 4, &members, &snaps, None),
            vec![0]
        );
    }

    #[test]
    fn diff_open_entry_change_cases() {
        let cur = [(0, 1), (1, 1), (2, 1)];
        assert_eq!(
            diff_open_entry_change(&[(0, 1), (1, 1), (2, 1)], &cur),
            None
        );
        assert_eq!(
            diff_open_entry_change(&[(1, 1), (2, 1), (3, 2)], &cur),
            Some(Change::Replace {
                from: (0, 1),
                to: (3, 2)
            })
        );
        assert_eq!(
            diff_open_entry_change(&[(0, 1), (1, 1), (2, 1), (3, 2)], &cur),
            Some(Change::Add { node: 3, stint: 2 })
        );
        assert_eq!(
            diff_open_entry_change(&[(1, 1), (2, 1)], &cur),
            Some(Change::Remove { node: 0, stint: 1 })
        );
        assert!(matches!(
            diff_open_entry_change(&[(2, 1), (3, 2), (4, 3)], &cur),
            Some(Change::Add { .. })
        ));
    }

    #[test]
    fn sharing_graph_cut_and_transfer_target() {
        // Two partitions joined only by bridge node 2: replacing 2 with 4 cuts the graph.
        let lists = Lists::new(vec![vec![0, 1, 2], vec![2, 3]]).unwrap();
        assert!(move_cuts_sharing_graph(&lists, 0, 2, 4));
        assert!(!move_cuts_sharing_graph(&lists, 0, 0, 4));

        assert_eq!(choose_transfer_target(77, 0, 0, &[0], None), None);
        assert_eq!(choose_transfer_target(77, 0, 0, &[0, 2, 1], None), Some(1));
        let marks = Marks::new();
        let target = choose_transfer_target(77, 0, 0, &[0, 1, 2], Some((&lists, &marks)));
        assert!(matches!(target, Some(1 | 2)));
    }
}
