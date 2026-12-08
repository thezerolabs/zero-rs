//! One replica's move, step by step: the next step from what the
//! partition's members show.

use super::NodeId;

/// A change of members registered with a partition's primary. Each end is a
/// node and the stint of its replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Change {
    /// `from` leaves and `to` joins in its place.
    Replace {
        /// The member that leaves.
        from: (NodeId, u64),
        /// The learner that joins.
        to: (NodeId, u64),
    },
    /// A node joins.
    Add {
        /// The node.
        node: NodeId,
        /// Its stint.
        stint: u64,
    },
    /// A member leaves.
    Remove {
        /// The node.
        node: NodeId,
        /// Its stint.
        stint: u64,
    },
}

/// A learner of a partition at a node: its stint, and the move's record it
/// joined for, the member it is to replace (none for an add).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Learner {
    stint: u64,
    record: Option<(NodeId, u64)>,
}

impl Learner {
    /// A learner of stint `stint` that joined for `record`.
    pub fn new(stint: u64, record: Option<(NodeId, u64)>) -> Learner {
        Learner { stint, record }
    }

    /// The learner's stint.
    pub fn stint(&self) -> u64 {
        self.stint
    }

    /// The member it is to replace, with that member's stint; none for an
    /// add.
    pub fn record(&self) -> Option<(NodeId, u64)> {
        self.record
    }
}

/// What a move reads of a partition, from its members and the target.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MemberState {
    /// The committed members, each with its stint.
    pub members: Vec<(NodeId, u64)>,
    /// The leader, if one is known.
    pub leader: Option<NodeId>,
    /// Whether the leader is still crossing/adopting an epoch or loading an
    /// inherited open membership entry from disk (so `change` and `handed_out`
    /// are not yet authoritative).
    pub leader_settling: bool,
    /// The change registered with the primary, if any.
    pub change: Option<Change>,
    /// Whether the registered change has been handed to the log.
    pub handed_out: bool,
    /// The learner at the move's target, if any.
    pub learner: Option<Learner>,
    /// Whether that learner has caught up.
    pub caught_up: bool,
    /// Whether that learner's views and sinks are live.
    pub views_live: bool,
    /// The nodes that report the committed change's epoch adopted and
    /// durable. Only those in `members` count toward the majority; `from`,
    /// which adopted the entry that removed it, never does.
    pub durable: Vec<NodeId>,
    /// The nodes in `members` that durably report the leader's current view
    /// anchored in their superblock (`durable_log_view == view` in the active
    /// epoch and not settling). A majority proves that no uncommitted marked
    /// entry from an earlier view can win a future view change, making it safe
    /// to drop a cancelled or timed-out move's learner while `from` is still a
    /// member.
    pub view_durable: Vec<NodeId>,
    /// Whether the member that left has forgotten the partition.
    pub forgotten: bool,
    /// Whether the move would cut the sharing graph.
    pub cuts_graph: bool,
}

/// What a move does next.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    /// The move cannot go on; it says why.
    Stop(Stop),
    /// Ask the target to join as a learner.
    Join,
    /// Wait for the learner to catch up.
    CatchUp,
    /// Build the learner's views and seed its sinks.
    ViewsAndSinks,
    /// Ask `from`, which leads, to hand the lead to another member.
    Transfer,
    /// Wait; it says for what.
    Wait(Wait),
    /// Register the change with the primary.
    Register,
    /// Wait for the change to commit and be durable at a majority.
    Commit,
    /// Ask `from` to forget the partition.
    Forget,
    /// Ask the primary to drop this move's change.
    DropChange,
    /// Ask the target to drop this move's learner.
    DropLearner,
    /// Nothing is left to do.
    Done,
}

/// Why a move stops.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stop {
    /// `from`, of the move's stint, is not a member: the move did not commit,
    /// or it did and `from` has been added back since under another stint,
    /// so that nothing is to be forgotten. Where the move did not commit, its
    /// learner was dropped first ([`Step::DropLearner`]) unless it was told
    /// to keep it.
    FromNotMember,
    /// The target is already a member.
    ToMember,
    /// The partition has one member, which cannot be replaced.
    SingleMember,
    /// The move would cut the sharing graph, and was not told to go on.
    Cut,
    /// Another change is registered and no learner of this move exists.
    OtherChange(Change),
    /// A learner of another move, or of an add, is at the target.
    OtherLearner(Learner),
    /// The change was handed out or has committed: too late to cancel.
    Committed,
    /// The primary refused to drop the change.
    ChangeDropRefused,
    /// The move waited past its time limit and keeps its learner, if it has
    /// one.
    TimedOut,
}

/// What a move waits for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Wait {
    /// Another change, registered first, to finish.
    OtherChange(Change),
    /// A leader to be known.
    Leader,
}

/// One move of partition `partition`'s replica from `from`, of stint
/// `from_stint`, to `to`.
///
/// The move is named by both ends and their stints: its change is
/// `Replace { from: (from, from_stint), to: (to, to_stint) }`. The target's
/// stint is the one its join answered, or, before that answer is known, the
/// stint of the learner at the target whose record is (`from`,
/// `from_stint`). A learner of another record is another move's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoveStep {
    partition: u32,
    from: NodeId,
    from_stint: u64,
    to: NodeId,
    to_stint: Option<u64>,
    keep: bool,
    keep_learner: bool,
    yes: bool,
}

impl MoveStep {
    /// A move of `partition` from `from` of stint `from_stint` to `to`.
    pub fn new(partition: u32, from: NodeId, from_stint: u64, to: NodeId) -> MoveStep {
        MoveStep {
            partition,
            from,
            from_stint,
            to,
            to_stint: None,
            keep: false,
            keep_learner: false,
            yes: false,
        }
    }

    /// The move with the target's stint, as its join answered it.
    pub fn with_to_stint(mut self, stint: u64) -> MoveStep {
        self.to_stint = Some(stint);
        self
    }

    /// The move told to keep `from`'s copy (`--keep`): nothing is forgotten.
    pub fn with_keep(mut self, keep: bool) -> MoveStep {
        self.keep = keep;
        self
    }

    /// The move told to keep its learner when it gives up
    /// (`--keep-learner`).
    pub fn with_keep_learner(mut self, keep: bool) -> MoveStep {
        self.keep_learner = keep;
        self
    }

    /// The move told to go on though it cuts the sharing graph (`--yes`).
    pub fn with_yes(mut self, yes: bool) -> MoveStep {
        self.yes = yes;
        self
    }

    /// The partition.
    pub fn partition(&self) -> u32 {
        self.partition
    }

    /// The member that leaves.
    pub fn from(&self) -> NodeId {
        self.from
    }

    /// Its stint.
    pub fn from_stint(&self) -> u64 {
        self.from_stint
    }

    /// The node that joins.
    pub fn to(&self) -> NodeId {
        self.to
    }

    /// The target's stint, if its join has answered.
    pub fn to_stint(&self) -> Option<u64> {
        self.to_stint
    }

    /// The target's stint: the one the join answered, or else that of the
    /// learner at the target whose record is this move's.
    fn stint_of_to(&self, s: &MemberState) -> Option<u64> {
        self.to_stint.or_else(|| {
            s.learner
                .filter(|l| l.record == Some((self.from, self.from_stint)))
                .map(|l| l.stint)
        })
    }

    /// Whether the learner at the target is this move's: its record names
    /// `from` and `from_stint`.
    fn has_learner(&self, s: &MemberState) -> bool {
        s.learner
            .is_some_and(|l| l.record == Some((self.from, self.from_stint)))
    }

    /// Whether `change` is this move's.
    pub fn owns(&self, change: &Change, s: &MemberState) -> bool {
        match (change, self.stint_of_to(s)) {
            (Change::Replace { from, to }, Some(ts)) => {
                *from == (self.from, self.from_stint) && *to == (self.to, ts)
            }
            _ => false,
        }
    }

    /// Where `from` stands: still a member of its stint, or gone with the
    /// move committed (the target a member of the move's stint, or of one
    /// not yet known), or gone some other way. Committed holds though `from`
    /// is a member again under another stint; [`MoveStep::next`] stops
    /// there and [`MoveStep::cancel`] says the move is committed.
    fn ends(&self, s: &MemberState) -> Ends {
        if s.members.contains(&(self.from, self.from_stint)) {
            return Ends::Open;
        }
        match s.members.iter().find(|m| m.0 == self.to) {
            Some(&(_, stint)) if self.stint_of_to(s).is_none_or(|ts| ts == stint) => {
                Ends::Committed
            }
            _ => Ends::FromGone,
        }
    }

    /// Whether a settled leader is known and a majority of `s.members` have
    /// durably anchored that leader's current view in their superblock.
    fn has_durable_view_quorum(s: &MemberState) -> bool {
        if s.leader.is_none() || s.leader_settling {
            return false;
        }
        let have = s
            .members
            .iter()
            .filter(|m| s.view_durable.contains(&m.0))
            .count();
        have > s.members.len() / 2
    }

    /// The next step, from what the members show now.
    pub fn next(&self, s: &MemberState) -> Step {
        match self.ends(s) {
            // Committed, and `from` added back since under another stint, as
            // two tools at once can do: nothing of its is to be forgotten.
            Ends::Committed if s.members.iter().any(|m| m.0 == self.from) => {
                return Step::Stop(Stop::FromNotMember);
            }
            Ends::Committed => {
                let durable = s
                    .members
                    .iter()
                    .filter(|m| s.durable.contains(&m.0))
                    .count();
                return if durable < s.members.len() / 2 + 1 {
                    Step::Commit
                } else if self.keep || s.forgotten {
                    Step::Done
                } else {
                    Step::Forget
                };
            }
            // `from` left by another change: this move's learner, if it is
            // there, goes first, unless told to keep it.
            Ends::FromGone if !self.keep_learner && self.has_learner(s) => {
                return Step::DropLearner;
            }
            Ends::FromGone => return Step::Stop(Stop::FromNotMember),
            Ends::Open => {}
        }
        if s.members.iter().any(|m| m.0 == self.to) {
            return Step::Stop(Stop::ToMember);
        }
        if let Some(c) = &s.change
            && self.owns(c, s)
        {
            return Step::Commit;
        }
        if s.members.len() == 1 {
            return Step::Stop(Stop::SingleMember);
        }
        if s.cuts_graph && !self.yes {
            return Step::Stop(Stop::Cut);
        }
        let Some(learner) = s.learner else {
            return match s.change {
                Some(c) => Step::Stop(Stop::OtherChange(c)),
                None => Step::Join,
            };
        };
        if learner.record != Some((self.from, self.from_stint)) {
            return Step::Stop(Stop::OtherLearner(learner));
        }
        if self.to_stint.is_some_and(|ts| ts != learner.stint) {
            return Step::Join;
        }
        if !s.caught_up {
            Step::CatchUp
        } else if !s.views_live {
            Step::ViewsAndSinks
        } else if let Some(c) = s.change {
            Step::Wait(Wait::OtherChange(c))
        } else if s.leader_settling {
            Step::Wait(Wait::Leader)
        } else {
            match s.leader {
                None => Step::Wait(Wait::Leader),
                Some(l) if l == self.from => Step::Transfer,
                Some(_) => Step::Register,
            }
        }
    }

    /// The step once the move has waited past its time limit, from what the
    /// members show now.
    ///
    /// While it waits for another change to end before its transfer or its
    /// registration, it drops its own learner (once a settled leader and
    /// durable view quorum confirm no earlier-view entry of this move can
    /// survive), unless told to keep it. Anywhere else it stops and keeps the
    /// learner: one catching up goes on following until the rate is raised or
    /// the move is cancelled, and once this move's change is registered the
    /// primary refuses the drop.
    pub fn give_up(&self, s: &MemberState) -> Step {
        if !self.keep_learner
            && self.has_learner(s)
            && matches!(self.next(s), Step::Wait(Wait::OtherChange(_)))
            && Self::has_durable_view_quorum(s)
        {
            Step::DropLearner
        } else {
            Step::Stop(Stop::TimedOut)
        }
    }

    /// The step of a cancel. `refused` is whether the primary refused to
    /// drop this move's change. Only this move's change and learner are
    /// dropped; a change handed out or committed is past cancelling.
    pub fn cancel(&self, s: &MemberState, refused: bool) -> Step {
        if refused {
            return Step::Stop(Stop::ChangeDropRefused);
        }
        let ends = self.ends(s);
        if matches!(ends, Ends::Committed) {
            return Step::Stop(Stop::Committed);
        }
        if let Some(c) = &s.change
            && self.owns(c, s)
        {
            return if s.handed_out {
                Step::Stop(Stop::Committed)
            } else {
                Step::DropChange
            };
        }
        if self.has_learner(s) {
            // While `from` is still a member, wait until a settled leader is
            // known (not crossing/adopting or loading an inherited open entry)
            // and a majority of `members` have durably anchored that leader's
            // view so no uncommitted marked entry for this move from an earlier
            // view can survive a view change.
            if matches!(ends, Ends::Open) && !Self::has_durable_view_quorum(s) {
                return Step::Wait(Wait::Leader);
            }
            return Step::DropLearner;
        }
        Step::Done
    }
}

/// Where a move's `from` stands in the members.
enum Ends {
    Open,
    Committed,
    FromGone,
}

/// What the target answers to a join.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum JoinAnswer {
    /// Join: no learner is here.
    Join,
    /// A learner of the same record is here already, of this stint.
    Has(u64),
    /// A learner of another record is here.
    Refused(Learner),
    /// The node has as many learners as it takes.
    Overloaded,
}

/// The target's answer to a join for `record` (the member to replace, none
/// for an add), given the learner it holds for the partition, how many
/// learners it holds in all, and how many it takes.
pub fn join(
    held: Option<&Learner>,
    record: Option<(NodeId, u64)>,
    learners: usize,
    max_moves: usize,
) -> JoinAnswer {
    match held {
        Some(l) if l.record == record => JoinAnswer::Has(l.stint),
        Some(l) => JoinAnswer::Refused(*l),
        None if learners >= max_moves => JoinAnswer::Overloaded,
        None => JoinAnswer::Join,
    }
}
