//! Simulated membership operator for [`ClusterWorld`].
//!
//! Exercises the single-step membership lifecycle (`Add`, `Remove`, `Replace`,
//! `NewAddress`, `drop_change`, stateless retirement via `retired_notice`, and
//! `drop_partition`) inside seeded fault mixes while respecting the active
//! epoch's fault budget (`damaged <= n - quorum(n)`).
//!
//! When [`ClusterPlan::reconfigure`] is `(0, 1)` (the default), nothing in
//! this module runs and no RNG values are drawn.

use zr_cluster::{
    AddressUse, ChangeAccepted, ChangeError, GroupRecord, Member, MemberAddress, MemberChange,
    MemberRole, OpenEntryInfo, PendingChangeInfo, quorum,
};
use zr_core::Nanos;
use zr_wal::batch::{BatchMark, decode_replica_batch_header_mark};

use super::{ClusterConfig, ClusterPlan, ClusterWorld, MS, PartitionSlot, store};

/// How long an un-handed-out change goal waits before the operator attempts
/// `drop_change` during a chaotic run.
const STALL_DROP_AFTER: Nanos = 1_500 * MS;
/// Interval between operator retries of the active goal across leader changes.
const RETRY_EVERY: Nanos = 20 * MS;

#[derive(Clone, Debug)]
struct Goal {
    change: MemberChange,
    learner: Option<u16>,
    base_epoch: u32,
    started_at: Nanos,
    last_try: Nanos,
}

/// Per-world state kept by the simulated membership operator.
#[derive(Default)]
pub(crate) struct Operator {
    goal: Option<Goal>,
    addr_seq: u16,
}

fn pending_names(pending: Option<&PendingChangeInfo>, learner: Option<u16>) -> bool {
    let Some(p) = pending else {
        return false;
    };
    let Some(node) = learner else {
        return true;
    };
    (match &p.change {
        MemberChange::Add(m) => m.node == node,
        MemberChange::Replace { new, .. } => new.node == node,
        MemberChange::Remove { node: n, .. } | MemberChange::NewAddress { node: n, .. } => {
            *n == node
        }
    }) || p.proposed.contains_node(node)
}

fn open_entry_names(open: Option<&OpenEntryInfo>, learner: Option<u16>) -> bool {
    let Some(o) = open else {
        return false;
    };
    let Some(node) = learner else {
        return true;
    };
    o.proposed.contains_node(node)
}

impl ClusterWorld {
    /// Product learner-drop gate computed solely from live non-stalled active
    /// members' reported `Replica::members()` snapshots (D573). When
    /// `weak_learner_drop_quorum` is set, lowers the required durable-view
    /// attestations from a majority to `1` to reproduce D573 resurrection.
    pub(crate) fn product_can_drop_learner_in(
        &self,
        rec: &GroupRecord,
        learner: Option<u16>,
    ) -> bool {
        let Some(primary_slot) = self.primary() else {
            return false;
        };
        let Some(primary) = self.nodes[primary_slot].replica.as_ref() else {
            return false;
        };
        let p_info = primary.members();
        if p_info.record.epoch != rec.epoch
            || p_info.settling
            || pending_names(p_info.pending.as_ref(), learner)
            || open_entry_names(p_info.open_entry.as_ref(), learner)
        {
            return false;
        }
        let req_view = primary.view();
        let required_quorum = if self.weak_learner_drop_quorum {
            1
        } else {
            quorum(rec.members.len())
        };
        let mut attested = 0usize;
        for m in rec.members.iter() {
            let Some(&slot) = self.slot_of.get(&m.node) else {
                continue;
            };
            if !self.reachable(slot)
                || !matches!(self.nodes[slot].slot_state, PartitionSlot::Running)
            {
                continue;
            }
            let Some(r) = self.nodes[slot].replica.as_ref() else {
                continue;
            };
            let info = r.members();
            if r.member_role() == MemberRole::Member
                && r.stint() == m.stint
                && info.record.epoch == rec.epoch
                && !info.settling
                && !pending_names(info.pending.as_ref(), learner)
                && !open_entry_names(info.open_entry.as_ref(), learner)
                && r.view() == req_view
                && info.durable_log_view == Some(req_view)
            {
                attested += 1;
            }
        }
        attested >= required_quorum
    }

    /// Drops `learner` if allowed by the product durable-view rule, counting
    /// drops that the omniscient check would have blocked.
    fn try_drop_learner(&mut self, rec: &GroupRecord, learner: u16) -> bool {
        if !self.product_can_drop_learner_in(rec, Some(learner)) {
            return false;
        }
        if !self.safe_to_drop_learner(rec) {
            self.non_omniscient_learner_drops += 1;
        }
        let _ = self.drop_partition(learner);
        true
    }

    /// Returns whether `node_id`'s slot is marked damaged, lost its
    /// change-placed superblock, or is currently an `Empty` slot despite being
    /// listed in the active epoch record.
    fn is_node_faulty_for_budget(&self, node_id: u16) -> bool {
        let is_listed = self
            .active_record
            .as_ref()
            .is_some_and(|rec| rec.members.contains_node(node_id));
        self.slot_of.get(&node_id).is_some_and(|&slot| {
            self.nodes[slot].damaged
                || matches!(self.nodes[slot].slot_state, PartitionSlot::LostChangePlaced)
                || (is_listed && matches!(self.nodes[slot].slot_state, PartitionSlot::Empty))
        })
    }

    /// Returns `true` only when every active member of `rec` is running and no
    /// running state or on-disk active log holds a pending registration or
    /// marked (or header-damaged) batch above `rec.q`. Prevents dropping a
    /// learner while an entry naming it may still commit across a crash.
    fn safe_to_drop_learner(&self, rec: &GroupRecord) -> bool {
        for m in rec.members.iter() {
            let Some(&slot) = self.slot_of.get(&m.node) else {
                return false;
            };
            let node = &self.nodes[slot];
            if !matches!(node.slot_state, PartitionSlot::Running) {
                return false;
            }
            let Some(r) = node.replica.as_ref() else {
                return false;
            };
            let info = r.members();
            if r.is_crossing() || info.open_entry.is_some() || info.pending.is_some() {
                return false;
            }
            let base = r.base().0;
            for (first, frame) in store::batches_on(&node.disk, self.cfg.store) {
                if first <= base || first <= rec.q {
                    continue;
                }
                match frame
                    .ok()
                    .and_then(|bytes| decode_replica_batch_header_mark(&bytes).ok())
                {
                    Some((_, mark)) if mark != BatchMark::Group => {}
                    _ => return false,
                }
            }
        }
        true
    }

    /// Returns whether `list` stays within the fault budget
    /// `damaged <= list.len() - quorum(list.len())`.
    fn within_fault_budget(&self, list: &[Member]) -> bool {
        if list.is_empty() {
            return false;
        }
        let max_faults = list.len().saturating_sub(quorum(list.len()));
        let bad = list
            .iter()
            .filter(|m| self.is_node_faulty_for_budget(m.node))
            .count();
        bad <= max_faults
    }

    /// Transitions durably retired running nodes to stateless retired mode (if
    /// enabled) and optionally reclaims retired or orphaned slots once a quorum
    /// of the active epoch holds at least the retiring epoch.
    fn sweep_retired_and_orphans(&mut self, plan: &ClusterPlan, force_reclaim: bool) {
        let active_learner = self.operator.goal.as_ref().and_then(|g| g.learner);
        let ids = self.node_ids.clone();
        for node_id in ids {
            let Some(&slot) = self.slot_of.get(&node_id) else {
                continue;
            };
            let is_active_member = self
                .active_record
                .as_ref()
                .is_some_and(|rec| rec.members.contains_node(node_id));
            if is_active_member {
                continue;
            }
            match &self.nodes[slot].slot_state {
                PartitionSlot::Running => {
                    let info = self.nodes[slot].replica.as_ref().map(|r| {
                        (
                            r.member_role(),
                            r.epoch(),
                            self.nodes[slot]
                                .last_durable_epoch
                                .is_some_and(|ep| ep >= r.epoch()),
                        )
                    });
                    if let Some((MemberRole::Retired, ep, true)) = info {
                        if plan.retire_stateless {
                            let silent =
                                !force_reclaim && self.quorum_at_epoch(ep) && self.rng.chance(1, 3);
                            let _ = self.retire_stateless(node_id, silent);
                        } else if force_reclaim && self.quorum_at_epoch(ep) {
                            let _ = self.drop_partition(node_id);
                        }
                    } else if let Some((MemberRole::Learner, _, true)) = info
                        && Some(node_id) != active_learner
                        && let Some(rec) = self.active_record.clone()
                        && self.product_can_drop_learner_in(&rec, Some(node_id))
                        && (force_reclaim || self.rng.chance(1, 2))
                    {
                        self.try_drop_learner(&rec, node_id);
                    }
                }
                PartitionSlot::RetiredStateless { area, .. } => {
                    let ep = area.record.epoch;
                    if self.quorum_at_epoch(ep) && (force_reclaim || self.rng.chance(1, 3)) {
                        let _ = self.drop_partition(node_id);
                    }
                }
                PartitionSlot::LostChangePlaced => {
                    let _ = self.drop_partition(node_id);
                }
                PartitionSlot::Empty => {}
            }
        }
    }

    /// Empty spare node numbers currently available to join as learners.
    fn empty_spares(&self) -> Vec<u16> {
        self.nodes
            .iter()
            .filter(|n| matches!(n.slot_state, PartitionSlot::Empty))
            .map(|n| n.node_id)
            .collect()
    }

    /// Collects resulting member lists of all in-flight membership changes
    /// above `self.active_record`.
    pub(crate) fn in_flight_proposed_lists(&self) -> Vec<zr_cluster::Members> {
        let Some(rec) = self.active_record.as_ref() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(goal) = self.operator.goal.as_ref()
            && goal.base_epoch == rec.epoch
            && let Some((_, m)) = super::history::expected_change_result(&rec.members, &goal.change)
        {
            out.push(m);
        }
        let allowed = self
            .history
            .allowed_changes_for_epoch(rec.epoch.saturating_add(1));
        if !allowed.is_empty()
            && (!self.safe_to_drop_learner(rec)
                || (0..self.n).any(|s| self.nodes[s].pending_hand_out.is_some()))
        {
            for m in allowed {
                if !out.contains(&m) {
                    out.push(m);
                }
            }
        }
        out
    }

    /// Returns whether the active epoch record contains a change-placed member
    /// whose superblock was lost (`LostChangePlaced`) or whose slot is `Empty`.
    pub(crate) fn has_lost_change_placed_member(&self) -> bool {
        self.active_record
            .as_ref()
            .is_some_and(|rec| self.lost_change_placed_member(rec).is_some())
    }

    /// Finds an active member that lost its change-placed superblock (or sits
    /// in an `Empty` slot) and needs replacement by the operator.
    fn lost_change_placed_member(&self, rec: &GroupRecord) -> Option<Member> {
        rec.members
            .iter()
            .find(|m| {
                self.slot_of.get(&m.node).is_some_and(|&slot| {
                    matches!(
                        self.nodes[slot].slot_state,
                        PartitionSlot::LostChangePlaced | PartitionSlot::Empty
                    )
                })
            })
            .cloned()
    }

    /// One randomized operator turn during [`ClusterWorld::chaos_step`].
    pub(crate) fn operator_step(&mut self, plan: &ClusterPlan) {
        if plan.reconfigure.0 == 0 {
            return;
        }
        if !self.rng.chance(plan.reconfigure.0, plan.reconfigure.1) {
            return;
        }
        self.sweep_retired_and_orphans(plan, false);
        let Some(rec) = self.active_record.clone() else {
            return;
        };

        // Keep an active damaged node in the group when `faults() > 0` and an
        // earlier replacement removed the only damaged member.
        if plan.damaged.is_none_or(|k| k > 0) {
            let max_bad = rec.members.len().saturating_sub(quorum(rec.members.len()));
            let cur_bad = rec
                .members
                .iter()
                .filter(|m| self.is_node_faulty_for_budget(m.node))
                .count();
            if cur_bad == 0 && max_bad > 0 && self.rng.chance(1, 6) {
                let proposed_lists = self.in_flight_proposed_lists();
                let candidates: Vec<usize> = self
                    .active_slots()
                    .into_iter()
                    .filter(|&slot| {
                        if self.nodes[slot].damaged {
                            return false;
                        }
                        let cand_node = self.nodes[slot].node_id;
                        std::iter::once(&rec.members)
                            .chain(proposed_lists.iter())
                            .all(|list| {
                                let max_f = list.len().saturating_sub(quorum(list.len()));
                                let bad = list
                                    .iter()
                                    .filter(|m| {
                                        m.node == cand_node
                                            || self.is_node_faulty_for_budget(m.node)
                                    })
                                    .count();
                                bad <= max_f
                            })
                    })
                    .collect();
                if let Some(slot) = self.pick(&candidates) {
                    self.nodes[slot].damaged = true;
                    if let Some(faults) = &plan.damaged_disk {
                        self.nodes[slot].own_disk_faults = true;
                        self.nodes[slot].disk.set_faults(faults.clone());
                    }
                    let id = self.nodes[slot].node_id;
                    self.note(|| format!("operator budget: node {id} may now suffer damage"));
                }
            }
        }

        // Advance or drop an existing operator goal.
        if let Some(goal) = self.operator.goal.clone() {
            if rec.epoch > goal.base_epoch {
                self.operator.goal = None;
                if let Some(learner) = goal.learner
                    && !rec.members.contains_node(learner)
                {
                    self.try_drop_learner(&rec, learner);
                }
                return;
            }
            if self.now >= goal.started_at.saturating_add(STALL_DROP_AFTER) {
                if let Some(leader) = self.primary_node()
                    && matches!(self.drop_change(leader), Ok(true))
                {
                    self.operator.goal = None;
                    if let Some(learner) = goal.learner {
                        self.try_drop_learner(&rec, learner);
                    }
                    return;
                }
                // Drop an un-registered goal only when the product durable-view
                // rule attests it is safe to drop.
                let safe = match goal.learner {
                    Some(learner) => self.try_drop_learner(&rec, learner),
                    None => self.product_can_drop_learner_in(&rec, None),
                };
                if safe {
                    self.operator.goal = None;
                    return;
                }
            }
            if self.now >= goal.last_try.saturating_add(RETRY_EVERY) {
                self.retry_goal(plan, &rec, goal, false);
            }
            return;
        }

        // Start a new goal: prioritize replacing a change-placed member that
        // lost its disk, otherwise draw a valid single-step change.
        if let Some(lost) = self.lost_change_placed_member(&rec) {
            self.start_replacement(plan, &rec, &lost);
            return;
        }
        let Some(leader) = self.primary_node() else {
            return;
        };
        if self.empty_spares().is_empty() {
            self.sweep_retired_and_orphans(plan, true);
        }
        let spares = self.empty_spares();
        let len = rec.members.len();
        let min_m = plan.min_members.max(1);
        let max_m = plan.max_members.max(min_m);

        let can_add = len < max_m && !spares.is_empty() && {
            let mut next = rec.members.as_slice().to_vec();
            next.push(ClusterConfig::member_for(spares[0], 1));
            self.within_fault_budget(&next)
        };
        let removable: Vec<Member> = if len > min_m && len > 1 {
            rec.members
                .iter()
                .filter(|m| {
                    if len == 2 && m.node == leader {
                        return false;
                    }
                    let next: Vec<Member> = rec
                        .members
                        .iter()
                        .filter(|o| o.node != m.node)
                        .cloned()
                        .collect();
                    self.within_fault_budget(&next)
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let replaceable: Vec<Member> = if len >= 2 && !spares.is_empty() {
            rec.members
                .iter()
                .filter(|m| {
                    let next: Vec<Member> = rec
                        .members
                        .iter()
                        .map(|o| {
                            if o.node == m.node {
                                ClusterConfig::member_for(spares[0], 1)
                            } else {
                                o.clone()
                            }
                        })
                        .collect();
                    self.within_fault_budget(&next)
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

        let mut kinds: Vec<u8> = Vec::with_capacity(4);
        if can_add {
            kinds.push(1);
        }
        if !removable.is_empty() {
            kinds.push(2);
        }
        if !replaceable.is_empty() {
            kinds.push(3);
        }
        if len > 0 {
            kinds.push(4);
        }
        if kinds.is_empty() {
            return;
        }
        let kind = kinds[self.rng.below(kinds.len() as u64) as usize];
        match kind {
            1 => {
                let spare = spares[self.rng.below(spares.len() as u64) as usize];
                let stint = self.next_stint();
                if self.join_learner(spare, stint, rec.clone()).is_err() {
                    return;
                }
                let change = MemberChange::Add(ClusterConfig::member_for(spare, stint));
                self.register_goal(plan, leader, rec.epoch, change, Some(spare));
            }
            2 => {
                let target = &removable[self.rng.below(removable.len() as u64) as usize];
                let change = MemberChange::Remove {
                    node: target.node,
                    stint: target.stint,
                };
                self.register_goal(plan, leader, rec.epoch, change, None);
            }
            3 => {
                let faulty: Vec<&Member> = replaceable
                    .iter()
                    .filter(|m| self.is_node_faulty_for_budget(m.node))
                    .collect();
                let old = if !faulty.is_empty() && self.rng.chance(1, 2) {
                    faulty[self.rng.below(faulty.len() as u64) as usize].clone()
                } else {
                    replaceable[self.rng.below(replaceable.len() as u64) as usize].clone()
                };
                self.start_replacement(plan, &rec, &old);
            }
            _ => {
                let slice = rec.members.as_slice();
                let target = &slice[self.rng.below(slice.len() as u64) as usize];
                self.addr_bump();
                let port = 50_000u16
                    .saturating_add(
                        (target
                            .node
                            .wrapping_mul(17)
                            .wrapping_add(self.operator.addr_seq))
                            % 14_000,
                    )
                    .max(1);
                let mut addrs = Vec::with_capacity(2);
                if let Ok(peer) = MemberAddress::new(AddressUse::Peer, format!("127.0.0.1:{port}"))
                {
                    addrs.push(peer);
                }
                if let Ok(cli) = MemberAddress::new(
                    AddressUse::Client,
                    format!("127.0.0.1:{}", port.saturating_add(1)),
                ) {
                    addrs.push(cli);
                }
                if addrs.is_empty() {
                    return;
                }
                let change = MemberChange::NewAddress {
                    node: target.node,
                    stint: target.stint,
                    addresses: addrs,
                };
                self.register_goal(plan, leader, rec.epoch, change, None);
            }
        }
    }

    fn addr_bump(&mut self) {
        self.operator.addr_seq = self.operator.addr_seq.wrapping_add(1).max(1);
    }

    fn start_replacement(&mut self, plan: &ClusterPlan, rec: &GroupRecord, old: &Member) {
        if rec.members.len() < 2 {
            return;
        }
        if self.empty_spares().is_empty() {
            self.sweep_retired_and_orphans(plan, true);
        }
        let spares = self.empty_spares();
        if spares.is_empty() {
            return;
        }
        let Some(leader) = self.primary_node() else {
            return;
        };
        let spare = spares[self.rng.below(spares.len() as u64) as usize];
        let stint = self.next_stint();
        if self.join_learner(spare, stint, rec.clone()).is_err() {
            return;
        }
        let change = MemberChange::Replace {
            old_node: old.node,
            old_stint: old.stint,
            new: ClusterConfig::member_for(spare, stint),
        };
        self.register_goal(plan, leader, rec.epoch, change, Some(spare));
    }

    fn register_goal(
        &mut self,
        plan: &ClusterPlan,
        leader: u16,
        base_epoch: u32,
        change: MemberChange,
        learner: Option<u16>,
    ) {
        match self.propose_change(leader, change.clone(), plan.change_hold) {
            Ok(ChangeAccepted::UnderWay) => {
                self.operator.goal = Some(Goal {
                    change,
                    learner,
                    base_epoch,
                    started_at: self.now,
                    last_try: self.now,
                });
            }
            Ok(ChangeAccepted::Done) => {
                if let Some(l) = learner
                    && let Some(rec) = self.active_record.clone()
                {
                    self.try_drop_learner(&rec, l);
                }
            }
            Err(_) => {
                // Keep learner-backed goals around briefly to retry across a
                // transient view change or busy window.
                self.operator.goal = Some(Goal {
                    change,
                    learner,
                    base_epoch,
                    started_at: self.now,
                    last_try: self.now,
                });
            }
        }
    }

    fn retry_goal(
        &mut self,
        plan: &ClusterPlan,
        rec: &GroupRecord,
        mut goal: Goal,
        settling: bool,
    ) {
        goal.last_try = self.now;
        if let Some(learner) = goal.learner
            && self
                .slot_of
                .get(&learner)
                .is_some_and(|&slot| !matches!(self.nodes[slot].slot_state, PartitionSlot::Running))
        {
            // Learner lost its disk and was reclaimed before promotion: drop
            // the stale registration if not yet handed out so a fresh join runs.
            if let Some(leader) = self.primary_node()
                && self.drop_change(leader).is_ok()
            {
                self.operator.goal = None;
                return;
            }
        }
        let Some(leader) = self.primary_node() else {
            self.operator.goal = Some(goal);
            return;
        };
        let replacing_lost = matches!(
            &goal.change,
            MemberChange::Replace { old_node, .. }
                if self.slot_of.get(old_node).is_some_and(|&s| {
                    matches!(
                        self.nodes[s].slot_state,
                        PartitionSlot::LostChangePlaced | PartitionSlot::Empty
                    )
                })
        );
        if !settling
            && !replacing_lost
            && let Some((_, next)) =
                super::history::expected_change_result(&rec.members, &goal.change)
            && !self.within_fault_budget(next.as_slice())
            && self.drop_change(leader).is_ok()
        {
            self.operator.goal = None;
            if let Some(l) = goal.learner {
                self.try_drop_learner(rec, l);
            }
            return;
        }
        if let MemberChange::Remove { node, .. } = &goal.change
            && rec.members.len() == 2
            && *node == leader
        {
            if settling {
                let any_open = self.active_slots().into_iter().any(|slot| {
                    self.nodes[slot].replica.as_ref().is_some_and(|r| {
                        r.members().open_entry.is_some() || r.members().pending.is_some()
                    })
                });
                if !any_open {
                    self.operator.goal = None;
                    return;
                }
            }
            self.operator.goal = Some(goal);
            return;
        }
        match self.propose_change(leader, goal.change.clone(), plan.change_hold) {
            Ok(ChangeAccepted::Done) => {
                self.operator.goal = None;
            }
            Ok(ChangeAccepted::UnderWay)
            | Err(
                ChangeError::NotPrimary { .. }
                | ChangeError::EntryOpen
                | ChangeError::HandedOut
                | ChangeError::AnotherInProgress,
            ) => {
                self.operator.goal = Some(goal);
            }
            Err(_) => {
                self.operator.goal = None;
                if let Some(learner) = goal.learner {
                    self.try_drop_learner(rec, learner);
                }
            }
        }
    }

    /// Drives any pending operator goal and replaces any change-placed member
    /// that lost its disk during chaos so the group reaches a clean settled
    /// configuration before final verification.
    pub(crate) fn drive_operator_to_settle(&mut self, plan: &ClusterPlan, within: Nanos) {
        self.calm_down();
        if let Some(rec) = self.active_record.clone() {
            for m in rec.members.iter() {
                if let Some(&slot) = self.slot_of.get(&m.node)
                    && !self.nodes[slot].is_formation
                    && matches!(self.nodes[slot].slot_state, PartitionSlot::Running)
                    && self.nodes[slot].sb_damaged
                    && !self.nodes[slot].disk.undisturbed(|| {
                        matches!(
                            zr_wal::verify_superblock(
                                &*self.nodes[slot].disk.dir(super::CLUSTER_META_DIR),
                            ),
                            Ok(report) if report.active.is_some_and(|(_, generation, _, _)| generation > 0)
                        )
                    })
                {
                    self.crash(slot);
                    self.start(slot);
                }
            }
        }
        let until = self.now.saturating_add(within);
        while self.now < until {
            self.sweep_retired_and_orphans(plan, true);
            let Some(rec) = self.active_record.clone() else {
                return;
            };
            if let Some(lost) = self.lost_change_placed_member(&rec) {
                let already_replacing = self.operator.goal.as_ref().is_some_and(|g| {
                    matches!(
                        &g.change,
                        MemberChange::Replace { old_node, old_stint, .. }
                            if *old_node == lost.node && *old_stint == lost.stint
                    )
                });
                if !already_replacing {
                    if let Some(prev) = self.operator.goal.clone()
                        && let Some(leader) = self.primary_node()
                        && self.drop_change(leader).is_ok()
                    {
                        self.operator.goal = None;
                        if let Some(l) = prev.learner {
                            self.try_drop_learner(&rec, l);
                        }
                    }
                    if self.operator.goal.is_none() {
                        self.start_replacement(plan, &rec, &lost);
                        self.advance(MS);
                        continue;
                    }
                }
            }
            if let Some(goal) = self.operator.goal.clone() {
                if rec.epoch > goal.base_epoch {
                    self.operator.goal = None;
                    if let Some(learner) = goal.learner
                        && !rec.members.contains_node(learner)
                    {
                        self.try_drop_learner(&rec, learner);
                    }
                    continue;
                }
                if self.now >= goal.last_try.saturating_add(RETRY_EVERY) {
                    self.retry_goal(plan, &rec, goal, true);
                }
                self.advance(MS);
                continue;
            }
            return;
        }
    }
}
