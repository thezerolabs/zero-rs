//! One replica of a partition's replication group, with the engine it runs
//! while it is the primary.
//!
//! The engine applies facts before its log append completes (D38), and an
//! application cannot undo what it applied (D13), so the state of an engine
//! whose batches a view change cuts off cannot be trusted. A member keeps
//! the two apart (D340):
//!
//! - a standby copy of the partition, fed only by committed batches, which
//!   its driver keeps beside it as it keeps the snapshot copy of a single
//!   node ([`Replica`](crate::Replica) in this crate), and which snapshots,
//!   views and sinks follow;
//! - an engine, built from that copy when the replica is the primary of its
//!   view and everything in its log is committed, which decides commands and
//!   appends them through a [`ReplicatedLog`]. It lasts one view: when the
//!   replica leaves the view, or stops, the member stops the engine, takes
//!   what it still had to say and drops it (D341).
//!
//! A [`Member`] does no I/O. Its driver calls the replica, then
//! [`Member::after`] with what the replica asked for, then carries that
//! out; [`Member::wants_core`] says when to hand it a copy of the standby
//! to build the engine from.

use std::collections::{BTreeMap, VecDeque};
use std::hash::Hash;
use std::sync::Arc;

use bytes::Bytes;
use zr_cluster::{
    AddressUse, Feed, GroupRecord, MemberRole, OpenReader, Output, ReadPoint, Replica, Role,
    replicated,
};
use zr_core::{
    App, Hooks, IdemKey, Lsn, Mark, Nanos, PartitionId, Promise, Records, Refusal, RefusalCode,
    RefusalRoute, Release, StateVersion, Timestamp,
};

use crate::engine::{Caller, Engine, EngineConfig, Outcome};
use crate::error::EngineError;
use crate::load::{LoadJob, Residency};
use crate::part::{Breaches, Core};

/// How long a client is asked to wait before it tries a primary that is
/// still taking over its partition again.
const TAKING_OVER_MS: u32 = 5;

/// What a member has done since it was made.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MemberStats {
    /// Engines built.
    pub promotions: u64,
    /// Engines stopped and dropped because the replica left its view.
    pub step_downs: u64,
    /// Engines stopped and dropped because the replica stopped.
    pub stops: u64,
    /// Requests that an engine held and refused `NotLeader` as it stepped
    /// down.
    pub refused_at_step_down: u64,
    /// Requests refused because the member had no engine.
    pub refused_without_engine: u64,
    /// Queries passed to the engine once their read barrier passed.
    pub queries_read: u64,
    /// Queries refused because their read barrier failed.
    pub queries_failed: u64,
}

/// A query waiting for its read barrier.
struct Waiting<A: App, T> {
    token: T,
    key: Vec<u8>,
    principal: Vec<u8>,
    tenant: Vec<u8>,
    after: Option<Lsn>,
    after_incarnation: Option<u32>,
    promise: Promise,
    /// Taken by the engine when the read is ready.
    query: Option<A::Query>,
}

struct Seat<A: App, T, H: Hooks<A>> {
    engine: Engine<A, T, H>,
    feed: Feed,
    epoch: u32,
    view: u64,
}

/// Cheap scalar key tracking whether the cached [`RefusalRoute`] is fresh.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct RouteKey {
    role: Role,
    member_role: MemberRole,
    leader: Option<u16>,
    epoch: u32,
    view: u64,
}

/// One replica of a partition's replication group, and the engine it runs
/// while it is the primary of its view.
pub struct Member<A: App, T: Clone + Eq + Hash, H: Hooks<A> = ()> {
    cfg: EngineConfig,
    point: ReadPoint,
    open: OpenReader,
    seat: Option<Seat<A, T, H>>,
    /// Queries waiting for their read barrier, by read id. The replica
    /// bounds them: it refuses a read when it holds too many.
    queries: BTreeMap<u64, Waiting<A, T>>,
    next_read: u64,
    /// Answers the member gave itself, and what an engine still had to say
    /// when it was dropped.
    answers: VecDeque<(T, Outcome<A>, u32, Release)>,
    /// Cached scalar state snapshot from the last [`Member::after`] call,
    /// updated with zero allocations on every turn.
    refusal_state: Option<RouteKey>,
    /// Lazily populated committed-record routing block refreshed only when a
    /// non-primary replica's [`RouteKey`] changes.
    refusal_route_cache: Option<(RouteKey, RefusalRoute)>,
    /// How many requests the member took itself, and how many the engines
    /// it has dropped took ([`Member::taken`]).
    taken: u64,
    now: Timestamp,
    stats: MemberStats,
    /// The partition's memory of breaches between one engine and the next:
    /// the ring of commands whose repeats are refused, and the minute in
    /// which `apply` writes aside.
    breaches: Option<Box<Breaches>>,
    /// Residency tags shared across every engine this member builds, for edge
    /// prefetch hints.
    residency: Option<Arc<Residency>>,
    /// Hint jobs left on an engine that stepped down or stopped, for the
    /// driver to return to the loader pool.
    spent: Vec<LoadJob>,
    /// Table versions held by an engine that stepped down or stopped, for the
    /// driver to drop off the partition thread.
    retired: Vec<Arc<dyn StateVersion>>,
    _app: std::marker::PhantomData<A>,
}

impl<A: App, T: Clone + Eq + Hash, H: Hooks<A>> Member<A, T, H> {
    /// A member with no engine yet. `point` is the read point of its
    /// replica's log, and `open` opens a reader of the replica's store:
    /// the engine reads its log through those, as the standby does.
    pub fn new(cfg: EngineConfig, point: ReadPoint, open: OpenReader) -> Member<A, T, H> {
        Member {
            cfg,
            point,
            open,
            seat: None,
            queries: BTreeMap::new(),
            next_read: 1,
            answers: VecDeque::new(),
            refusal_state: None,
            refusal_route_cache: None,
            taken: 0,
            now: Timestamp::default(),
            stats: MemberStats::default(),
            breaches: None,
            residency: None,
            spent: Vec::new(),
            retired: Vec::new(),
            _app: std::marker::PhantomData,
        }
    }

    /// Gives the member the residency tags shared with the runtime's edges:
    /// every engine built by [`Member::promote`] clears and tags into them.
    ///
    /// **Not stable.**
    #[doc(hidden)]
    pub fn set_residency(&mut self, residency: Arc<Residency>) {
        self.residency = Some(residency);
    }

    /// A hint job left behind by the last engine that stepped down or stopped,
    /// to return to the loader pool.
    ///
    /// **Not stable.**
    #[doc(hidden)]
    pub fn take_spent(&mut self) -> Option<LoadJob> {
        self.spent.pop()
    }

    /// A table version left behind by the last engine that stepped down or
    /// stopped, to drop off the partition thread.
    ///
    /// **Not stable.**
    #[doc(hidden)]
    pub fn take_retired(&mut self) -> Option<Arc<dyn StateVersion>> {
        self.retired.pop()
    }

    /// The read point of the replica's log, shared with every reader of it.
    pub fn point(&self) -> &ReadPoint {
        &self.point
    }

    /// The engine, while the replica is the primary and has one.
    pub fn engine(&self) -> Option<&Engine<A, T, H>> {
        self.seat.as_ref().map(|seat| &seat.engine)
    }

    /// The engine, for the driver: to hand out its catch-ups and hear back
    /// from them, and to look at its stats.
    pub fn engine_mut(&mut self) -> Option<&mut Engine<A, T, H>> {
        self.seat.as_mut().map(|seat| &mut seat.engine)
    }

    /// What the member has done.
    pub fn stats(&self) -> &MemberStats {
        &self.stats
    }

    /// A count that moves whenever the member or its engine takes a request:
    /// from then on the request's answer comes out of
    /// [`Member::next_outcome`], also after [`Member::halt`], and nobody
    /// else may give it another. For a driver that catches a panic of the
    /// application, as [`Engine::taken`] is: if the count has not moved
    /// since the driver read it before it offered a request, the answer is
    /// the driver's to give.
    pub fn taken(&self) -> u64 {
        self.taken + self.seat.as_ref().map_or(0, |seat| seat.engine.taken())
    }

    /// Stops the engine, if there is one, for a reason outside it, as
    /// [`Engine::halt`] does, and refuses every query that waits for its
    /// read barrier with the same reason. For the driver to call when it can
    /// no longer trust the state, for example after the application
    /// panicked: every request the member took still gets its one answer
    /// from [`Member::next_outcome`].
    pub fn halt(&mut self, reason: impl Into<String>) {
        let reason = reason.into();
        if let Some(seat) = self.seat.as_mut() {
            seat.engine.halt(reason.clone());
        }
        let inc = self.incarnation();
        for (_, w) in std::mem::take(&mut self.queries) {
            self.stats.queries_failed += 1;
            let refusal = Refusal::new(RefusalCode::Stopped, reason.clone());
            self.answers
                .push_back((w.token, Outcome::Refused(refusal), inc, refusal_release()));
        }
    }

    /// Gives the member the time, for the engine's records and timers.
    pub fn set_time(&mut self, now: Timestamp) {
        if now > self.now {
            self.now = now;
        }
        if let Some(seat) = self.seat.as_mut() {
            seat.engine.set_time(now);
        }
    }

    /// Builds a [`RefusalRoute`] strictly from `replica`'s committed
    /// [`GroupRecord`], reading only [`AddressUse::Client`] addresses and never
    /// unverified gossip or link-said addresses.
    ///
    /// For unaddressed legacy groups (where no member in the committed record
    /// carries an [`AddressUse::Client`] address), `members` and `address` are
    /// left empty so clients retain node-index leader fallback compatibility.
    pub fn committed_route(replica: &Replica) -> RefusalRoute {
        committed_route_with_leader(replica).1
    }

    /// Brings the member in line with its replica after any call into it,
    /// before the driver carries out `out`. The read point moves; a batch a
    /// reader found damaged is read back; the queries whose barrier passed
    /// go to the engine, and those whose barrier failed are refused; if the
    /// replica left the view the engine was built in (other than continuing
    /// directly as primary of the next epoch's first view), or stopped, the
    /// engine is stopped and dropped. Otherwise any handed-out membership
    /// change body in `out` is given to [`Engine::change`] (reporting a
    /// refusal back through [`Replica::change_refused`]; accepting a body
    /// does not guarantee commit, because a step-down or stop before adoption
    /// resolves the change solely from the log), what the group committed
    /// completes the engine's append, the engine ticks, and the batch it
    /// built goes to the replica, which `written` sees first with the
    /// position of its first record.
    pub fn after(
        &mut self,
        replica: &mut Replica,
        out: &mut Vec<Output>,
        written: &mut dyn FnMut(Lsn, &Records),
    ) {
        let mut no_clock: Option<&mut dyn FnMut() -> u64> = None;
        self.after_inner(replica, out, written, &mut no_clock);
    }

    /// Like [`Member::after`], sampling `clock_us_fn` to enforce
    /// [`EngineConfig::timer_budget`] whenever due timers fire on a replicated
    /// primary.
    pub fn after_with_timer_clock(
        &mut self,
        replica: &mut Replica,
        out: &mut Vec<Output>,
        written: &mut dyn FnMut(Lsn, &Records),
        mut clock_us_fn: impl FnMut() -> u64,
    ) {
        let mut clock: Option<&mut dyn FnMut() -> u64> = Some(&mut clock_us_fn);
        self.after_inner(replica, out, written, &mut clock);
    }

    fn after_inner(
        &mut self,
        replica: &mut Replica,
        out: &mut Vec<Output>,
        written: &mut dyn FnMut(Lsn, &Records),
        clock_us_fn: &mut Option<&mut dyn FnMut() -> u64>,
    ) {
        let key = RouteKey {
            role: replica.role(),
            member_role: replica.member_role(),
            leader: replica.leader(),
            epoch: replica.epoch(),
            view: replica.view(),
        };
        self.refusal_state = Some(key);
        if matches!(key.role, Role::Backup | Role::ViewChange | Role::Recovering)
            && self.refusal_route_cache.as_ref().map(|(k, _)| *k) != Some(key)
        {
            self.refusal_route_cache = Some((key, Self::committed_route(replica)));
        }
        self.point.set_first(replica.base().next());
        self.point.set(replica.readable());
        if let Some(lsn) = self.point.take_suspect() {
            replica.suspect(lsn, out);
        }
        let mut stay = if let Some(seat) = self.seat.as_mut() {
            if replica.role() == Role::Primary
                && replica.epoch() == seat.epoch
                && replica.view() == seat.view
            {
                true
            } else if replica.continued_from(seat.epoch, seat.view) {
                seat.epoch = replica.epoch();
                seat.view = replica.view();
                true
            } else {
                false
            }
        } else {
            false
        };
        if stay && let Some(seat) = self.seat.as_mut() {
            seat.engine.sync_read_only_fence(&replica.effective_fence());
            if !seat.feed.busy() && replica.head() > seat.engine.core().applied() {
                stay = false;
            }
        }
        if self.seat.is_some() && !stay {
            self.leave(replica);
        }
        self.reads(replica, out);
        self.hand_outs(replica, out);
        let mut appended = false;
        if let Some(seat) = self.seat.as_mut() {
            seat.feed.settle_at(replica, replica.commit_mem());
            match clock_us_fn.as_mut() {
                Some(clock) => {
                    seat.engine.tick_with_timer_clock(|| (**clock)());
                }
                None => {
                    seat.engine.tick();
                }
            }
            let before = out.len();
            seat.feed.submit(replica, out, written);
            appended = out.len() > before;
            if seat.engine.wants_memory_settle()
                && let Some(upto) = seat.feed.flying_lsn()
            {
                let before_mem = replica.commit_mem();
                replica.want_memory(upto, out);
                if replica.commit_mem() > before_mem
                    && seat.feed.settle_at(replica, replica.commit_mem())
                {
                    match clock_us_fn.as_mut() {
                        Some(clock) => {
                            seat.engine.tick_with_timer_clock(|| (**clock)());
                        }
                        None => {
                            seat.engine.tick();
                        }
                    }
                    let before2 = out.len();
                    seat.feed.submit(replica, out, written);
                    appended |= out.len() > before2;
                }
            }
        }
        if appended {
            self.reads(replica, out);
        }
    }

    /// Where the engine is to be built from, when the replica is ready for
    /// one: it is the primary, everything in its log is committed and can be
    /// read, and it has no engine. The driver then calls
    /// [`Member::promote`] with a copy of the standby that has applied up
    /// to this position, or a copy from before it that the log reaches back
    /// to. For an application with tables the copy is at this position: the
    /// standby keeps the tables in its store, and the engine is built with
    /// an empty table at the head of the log.
    ///
    /// Also the head while the engine waits for a copy of its state after a
    /// record broke a limit ([`Engine::wants_state`]): the copy given to
    /// [`Member::promote`] then goes to that engine.
    pub fn wants_core(&self, replica: &Replica) -> Option<Lsn> {
        let head = replica.head();
        let ready = replica.role() == Role::Primary
            && replica.commit() == head
            && replica.readable() == head;
        match &self.seat {
            _ if !ready => None,
            None => Some(head),
            Some(seat) => (seat.engine.wants_state() == Some(head)).then_some(head),
        }
    }

    /// Builds the engine from `core`, a copy of the partition no further
    /// than [`Member::wants_core`] says, and the log from there to the
    /// replica's head. Returns whether it did: not if the replica is no
    /// longer ready for one. Fails as [`Engine::from_core`] does, for
    /// example while a batch of the log is damaged and being repaired; the
    /// driver tries again later.
    ///
    /// While the engine there is waits for a copy of its state, it takes it
    /// from `core` ([`Engine::rebuild`]) and stays: `hooks` are dropped and
    /// the result is false. The replica stays in its group.
    pub fn promote(
        &mut self,
        replica: &Replica,
        mut core: Core<A>,
        hooks: H,
    ) -> Result<bool, EngineError> {
        let Some(head) = self.wants_core(replica) else {
            return Ok(false);
        };
        core.sync_read_only_fence(&replica.effective_fence());
        if let Some(seat) = self.seat.as_mut() {
            seat.engine.rebuild(core)?;
            return Ok(false);
        }
        self.point.set_first(replica.base().next());
        self.point.set(replica.readable());
        let (log, feed) = replicated(
            head,
            self.point.clone(),
            self.open.clone(),
            replica.config().max_batch_bytes,
        );
        // The log is the group's, so it must take every group record.
        let mut engine = Engine::from_core_in(
            core,
            hooks,
            Box::new(log),
            self.cfg.clone(),
            true,
            self.residency.clone(),
        )?;
        let kind = match self.cfg.durability {
            crate::Durability::Strict => zr_core::RunKind::ViewStrict,
            crate::Durability::Relaxed => zr_core::RunKind::ViewRelaxed,
        };
        engine.set_run(
            zr_core::Run {
                kind,
                id: replica.view(),
                floor: head,
                hash: replica.chain_hash_at(head).unwrap_or(0),
            },
            crate::RunHistory::default(),
        );
        engine.set_time(self.now);
        if let Some(breaches) = self.breaches.take() {
            engine.give_breaches(breaches);
        }
        self.seat = Some(Seat {
            engine,
            feed,
            epoch: replica.epoch(),
            view: replica.view(),
        });
        self.stats.promotions += 1;
        Ok(true)
    }

    /// Stops and drops the engine: the replica left the view it was built
    /// in, or stopped.
    fn leave(&mut self, replica: &Replica) {
        let Some(mut seat) = self.seat.take() else {
            return;
        };
        // What the group committed while this replica was the primary settles
        // at its respective point: Replicated items up to `commit_mem`, Durable
        // items up to `commit` only.
        seat.feed.settle_at(replica, replica.commit_mem());
        let stopped = replica.role() == Role::Stopped;
        if stopped {
            seat.feed.stop();
        } else {
            seat.feed.step_down(replica.view(), replica.leader());
        }
        seat.engine.tick();
        if stopped {
            seat.engine
                .halt("the replica stopped after a write or a sync failed");
            self.stats.stops += 1;
        } else {
            seat.engine.step_down(replica.leader());
            self.stats.step_downs += 1;
        }
        let inc = seat.engine.incarnation();
        let mut step_down_route: Option<(PartitionId, Option<u16>, RefusalRoute)> = None;
        while let Some((token, mut outcome, release)) = seat.engine.next_released() {
            match &mut outcome {
                Outcome::Refused(refusal) if refusal.code == RefusalCode::NotLeader => {
                    let (partition, leader, route) = step_down_route.get_or_insert_with(|| {
                        let (leader, route) = committed_route_with_leader(replica);
                        (replica.partition(), leader, route)
                    });
                    enrich_not_leader(refusal, *partition, *leader, route);
                }
                Outcome::Ended { refusal, .. } if refusal.code == RefusalCode::NotLeader => {
                    let (partition, leader, route) = step_down_route.get_or_insert_with(|| {
                        let (leader, route) = committed_route_with_leader(replica);
                        (replica.partition(), leader, route)
                    });
                    enrich_not_leader(refusal, *partition, *leader, route);
                }
                _ => {}
            }
            if outcome.is_answer()
                && outcome
                    .refusal()
                    .is_some_and(|r| r.code == RefusalCode::NotLeader)
            {
                self.stats.refused_at_step_down += 1;
            }
            self.answers.push_back((token, outcome, inc, release));
        }
        // The count of what was taken never goes back.
        self.taken += seat.engine.taken();
        self.breaches = seat.engine.take_breaches();
        while let Some(job) = seat.engine.spent() {
            self.spent.push(job);
        }
        self.retired.clear();
        seat.engine.take_versions(&mut self.retired);
    }

    /// Takes the outcomes of the member's own reads out of `out`.
    fn reads(&mut self, replica: &Replica, out: &mut Vec<Output>) {
        if self.queries.is_empty() {
            return;
        }
        let mut kept = Vec::with_capacity(out.len());
        for o in out.drain(..) {
            match o {
                Output::ReadReady { id, .. } if self.queries.contains_key(&id) => {
                    match (self.seat.as_mut(), self.queries.get_mut(&id)) {
                        (Some(seat), Some(w)) if w.query.is_some() => {
                            self.stats.queries_read += 1;
                            let caller = Caller {
                                key: &w.key,
                                principal: &w.principal,
                                tenant: &w.tenant,
                            };
                            // The query stays among those that wait until
                            // the engine has taken it. If the application
                            // panics while it answers, the query is still
                            // here for `halt` to refuse (DX11202).
                            if let Some(query) = w.query.take() {
                                seat.engine.query_with_incarnation(
                                    w.token.clone(),
                                    &caller,
                                    w.after,
                                    w.after_incarnation,
                                    query,
                                    w.promise,
                                );
                            }
                            self.queries.remove(&id);
                        }
                        _ => {
                            if let Some(w) = self.queries.remove(&id) {
                                self.stats.queries_failed += 1;
                                let refusal = self.refusal();
                                let inc = self.incarnation();
                                self.answers.push_back((
                                    w.token,
                                    Outcome::Refused(refusal),
                                    inc,
                                    refusal_release(),
                                ));
                            }
                        }
                    }
                }
                Output::ReadFailed { id, mut refusal } if self.queries.contains_key(&id) => {
                    if let Some(w) = self.queries.remove(&id) {
                        self.stats.queries_failed += 1;
                        if refusal.code == RefusalCode::NotLeader {
                            let (leader, route) = committed_route_with_leader(replica);
                            enrich_not_leader(&mut refusal, replica.partition(), leader, &route);
                        }
                        let inc = self.incarnation();
                        self.answers.push_back((
                            w.token,
                            Outcome::Refused(refusal),
                            inc,
                            refusal_release(),
                        ));
                    }
                }
                other => kept.push(other),
            }
        }
        *out = kept;
    }

    /// Passes any handed-out membership change body in `out` to the mounted
    /// engine, reporting refusals back to `replica`.
    fn hand_outs(&mut self, replica: &mut Replica, out: &mut Vec<Output>) {
        if !out.iter().any(|o| matches!(o, Output::HandOut { .. })) {
            return;
        }
        let mut kept = Vec::with_capacity(out.len());
        for o in out.drain(..) {
            match o {
                Output::HandOut { epoch, body } => {
                    if epoch != replica.epoch() {
                        continue;
                    }
                    match self.seat.as_mut() {
                        Some(seat) => {
                            if let Err(refusal) = seat.engine.change(&body) {
                                replica.change_refused(refusal.detail, &mut kept);
                            }
                        }
                        None => {
                            replica.change_refused("the primary has no engine yet", &mut kept);
                        }
                    }
                }
                other => kept.push(other),
            }
        }
        *out = kept;
    }

    fn refusal(&self) -> Refusal {
        match self.refusal_state {
            None => Refusal::not_leader(None, "the replica has not joined its group yet")
                .with_partition(self.cfg.partition),
            Some(key) => {
                let mut refusal = refusal_of_state(key.role, key.leader);
                if refusal.code == RefusalCode::NotLeader {
                    refusal = refusal.with_partition(self.cfg.partition);
                    if let Some((_, route)) =
                        self.refusal_route_cache.as_ref().filter(|(k, _)| *k == key)
                    {
                        refusal = refusal.with_route(route.clone());
                    }
                }
                refusal
            }
        }
    }

    fn refuse(&mut self, token: T) {
        self.stats.refused_without_engine += 1;
        self.taken += 1;
        let refusal = self.refusal();
        let inc = self.incarnation();
        self.answers
            .push_back((token, Outcome::Refused(refusal), inc, refusal_release()));
    }

    /// The current applied incarnation of the active engine, or `0` while
    /// this member holds no engine.
    pub fn incarnation(&self) -> u32 {
        self.seat.as_ref().map_or(0, |s| s.engine.incarnation())
    }

    /// Decides a command, if the replica is the primary and its engine is
    /// up; refuses it otherwise.
    pub fn command(
        &mut self,
        token: T,
        caller: &Caller<'_>,
        idem: Option<IdemKey>,
        command: A::Command,
    ) {
        self.command_with(token, caller, idem, command, Promise::Durable);
    }

    /// Decides a command under `promise`, if the replica is the primary and
    /// its engine is up; refuses it otherwise.
    pub fn command_with(
        &mut self,
        token: T,
        caller: &Caller<'_>,
        idem: Option<IdemKey>,
        command: A::Command,
        promise: Promise,
    ) {
        self.command_with_meta(token, caller, idem, command, None, promise);
    }

    /// Decides a [`crate::CausalCommand`] on the primary engine, persisting its
    /// [`zr_wal::CausalEnvelope`] alongside the committed record.
    pub fn command_causal(
        &mut self,
        token: T,
        caller: &Caller<'_>,
        idem: Option<IdemKey>,
        causal: crate::CausalCommand<A::Command>,
        promise: Promise,
    ) {
        let meta = causal.meta();
        self.command_with_meta(token, caller, idem, causal.command, Some(meta), promise);
    }

    /// Decides a command on the primary engine under `promise` with optional
    /// [`crate::CommandMeta`].
    pub fn command_with_meta(
        &mut self,
        token: T,
        caller: &Caller<'_>,
        idem: Option<IdemKey>,
        command: A::Command,
        meta: Option<crate::CommandMeta>,
        promise: Promise,
    ) {
        match self.seat.as_mut() {
            Some(seat) => seat
                .engine
                .command_with_meta(token, caller, idem, command, meta, promise),
            None => self.refuse(token),
        }
    }

    /// Answers a query once a round of the replica's heartbeats shows it is
    /// still the primary, or under `QueryMode::Lease` once its backups'
    /// leases do, so that a primary the group has left behind never answers
    /// from what it holds (D342, D381). `now` is the replica's clock.
    #[allow(
        clippy::too_many_arguments,
        reason = "a query and the replica it waits on"
    )]
    pub fn query(
        &mut self,
        replica: &mut Replica,
        now: Nanos,
        token: T,
        caller: &Caller<'_>,
        after: Option<Lsn>,
        query: A::Query,
        out: &mut Vec<Output>,
    ) {
        self.query_with(
            replica,
            now,
            token,
            caller,
            after,
            None,
            query,
            Promise::Durable,
            out,
        );
    }

    /// Answers a query at the read point `promise` names, checking `after` in
    /// `after_incarnation` (or the current incarnation when `None`).
    #[allow(
        clippy::too_many_arguments,
        reason = "a query, its position incarnation, read point, and the replica it waits on"
    )]
    pub fn query_with(
        &mut self,
        replica: &mut Replica,
        now: Nanos,
        token: T,
        caller: &Caller<'_>,
        after: Option<Lsn>,
        after_incarnation: Option<u32>,
        query: A::Query,
        promise: Promise,
        out: &mut Vec<Output>,
    ) {
        if self.seat.is_none() {
            return self.refuse(token);
        }
        let id = self.next_read;
        self.next_read += 1;
        match replica.read_with(now, id, promise, out) {
            Ok(()) => {
                self.taken += 1;
                self.queries.insert(
                    id,
                    Waiting {
                        token,
                        key: caller.key.to_vec(),
                        principal: caller.principal.to_vec(),
                        tenant: caller.tenant.to_vec(),
                        after,
                        after_incarnation,
                        promise,
                        query: Some(query),
                    },
                );
                // The barrier can pass at once: a group of one replica has
                // no one else to ask.
                self.reads(replica, out);
            }
            Err(mut refusal) => {
                if refusal.code == RefusalCode::NotLeader {
                    let (leader, route) = committed_route_with_leader(replica);
                    enrich_not_leader(&mut refusal, replica.partition(), leader, &route);
                }
                self.taken += 1;
                let inc = self.incarnation();
                self.answers
                    .push_back((token, Outcome::Refused(refusal), inc, refusal_release()));
            }
        }
    }

    /// Submits a cluster-wide read-only write fence at monotonic `fence_epoch`
    /// on this primary, writing through the mounted [`Engine`] when promoted or
    /// directly through `replica` before engine promotion.
    pub fn fence_read_only(
        &mut self,
        replica: &mut Replica,
        fence_epoch: u64,
        out: &mut Vec<Output>,
    ) -> Result<Lsn, Refusal> {
        if replica.role() != Role::Primary {
            let mut refusal = self.refusal();
            if refusal.code != RefusalCode::NotLeader {
                let (leader, route) = committed_route_with_leader(replica);
                refusal = Refusal::not_leader(leader, "the replica is not the primary");
                enrich_not_leader(&mut refusal, replica.partition(), leader, &route);
            }
            return Err(refusal);
        }
        let eff = replica.effective_fence();
        match self.seat.as_mut() {
            Some(seat) => {
                seat.engine.sync_read_only_fence(&eff);
                seat.engine.fence_read_only(fence_epoch)
            }
            None => replica.submit_read_only_fence(fence_epoch, out),
        }
    }

    /// Submits a cluster-wide unfence at strictly higher monotonic `new_epoch`
    /// on this primary, writing through the mounted [`Engine`] when promoted or
    /// directly through `replica` before engine promotion.
    pub fn unfence_read_only(
        &mut self,
        replica: &mut Replica,
        new_epoch: u64,
        out: &mut Vec<Output>,
    ) -> Result<Lsn, Refusal> {
        if replica.role() != Role::Primary {
            let mut refusal = self.refusal();
            if refusal.code != RefusalCode::NotLeader {
                let (leader, route) = committed_route_with_leader(replica);
                refusal = Refusal::not_leader(leader, "the replica is not the primary");
                enrich_not_leader(&mut refusal, replica.partition(), leader, &route);
            }
            return Err(refusal);
        }
        let eff = replica.effective_fence();
        match self.seat.as_mut() {
            Some(seat) => {
                seat.engine.sync_read_only_fence(&eff);
                seat.engine.unfence_read_only(new_epoch)
            }
            None => replica.submit_unfence(new_epoch, out),
        }
    }

    /// Writes a system record, if the replica is the primary and its engine
    /// is up ([`Engine::system`]); refuses it otherwise, as a command is
    /// refused there, with the primary named when it is known.
    pub fn system(&mut self, kind: u8, entries: &[(&[u8], Timestamp)]) -> Result<Lsn, Refusal> {
        match self.seat.as_mut() {
            Some(seat) => seat.engine.system(kind, entries),
            None => {
                self.stats.refused_without_engine += 1;
                Err(self.refusal())
            }
        }
    }

    /// Appends an empty timestamp record through the active engine, if this
    /// member currently leads with an engine mounted.
    pub fn stamp(&mut self) -> Result<Lsn, Refusal> {
        match self.seat.as_mut() {
            Some(seat) => seat.engine.stamp(),
            None => {
                self.stats.refused_without_engine += 1;
                Err(self.refusal())
            }
        }
    }

    /// Passes a signal to the engine, or refuses it.
    pub fn signal(&mut self, token: T, key: &[u8], payload: Bytes) {
        match self.seat.as_mut() {
            Some(seat) => seat.engine.signal(token, key, payload),
            None => self.refuse(token),
        }
    }

    /// Subscribes to `key` on the engine, or refuses.
    pub fn subscribe(&mut self, token: T, key: &[u8]) {
        self.subscribe_with(token, key, Promise::Durable);
    }

    /// Subscribes to `key` at the read point `promise` names, or refuses.
    pub fn subscribe_with(&mut self, token: T, key: &[u8], promise: Promise) {
        match self.seat.as_mut() {
            Some(seat) => seat.engine.subscribe_with(token, key, promise),
            None => self.refuse(token),
        }
    }

    /// Subscribes to `key` from the item after mark `after`, as a
    /// subscriber does that resumes after its primary stepped down, or
    /// refuses. `replica` supplies the in-memory view history used to judge
    /// the mark's run.
    pub fn subscribe_after(
        &mut self,
        replica: &Replica,
        token: T,
        key: &[u8],
        after: impl Into<Mark>,
    ) {
        self.subscribe_after_with(replica, token, key, after, None, Promise::Durable);
    }

    /// Subscribes to `key` after `after` in `after_incarnation` at the read
    /// point `promise` names, or refuses.
    pub fn subscribe_after_with(
        &mut self,
        replica: &Replica,
        token: T,
        key: &[u8],
        after: impl Into<Mark>,
        after_incarnation: Option<u32>,
        promise: Promise,
    ) {
        let mark = after.into();
        match self.seat.as_mut() {
            Some(seat) => {
                let judgement = judge_group(replica, seat.engine.current_run(), mark);
                seat.engine.subscribe_after_judged(
                    token,
                    key,
                    mark,
                    after_incarnation,
                    promise,
                    Some(judgement),
                );
            }
            None => self.refuse(token),
        }
    }

    /// Subscribes `caller` to `key` on the engine (live when `after` is `None`,
    /// or resuming after `after` when `Some`), checking [`App::admit`] in
    /// command order on the partition thread, or refuses.
    pub fn subscribe_as(
        &mut self,
        replica: &Replica,
        token: T,
        caller: &[u8],
        key: &[u8],
        after: Option<Mark>,
    ) {
        self.subscribe_as_with(replica, token, caller, key, after, None, Promise::Durable);
    }

    /// Subscribes `caller` to `key` after `after` in `after_incarnation` at
    /// the read point `promise` names, checking [`App::admit`] in command order
    /// on the partition thread, or refuses.
    #[allow(clippy::too_many_arguments)]
    pub fn subscribe_as_with(
        &mut self,
        replica: &Replica,
        token: T,
        caller: &[u8],
        key: &[u8],
        after: Option<Mark>,
        after_incarnation: Option<u32>,
        promise: Promise,
    ) {
        match self.seat.as_mut() {
            Some(seat) => {
                let judgement =
                    after.map(|mark| judge_group(replica, seat.engine.current_run(), mark));
                seat.engine.subscribe_as_judged(
                    token,
                    caller,
                    key,
                    after,
                    after_incarnation,
                    promise,
                    judgement,
                );
            }
            None => self.refuse(token),
        }
    }

    /// Answers `token` once `lsn` in `incarnation` is durable on the active
    /// engine, or refuses.
    pub fn wait_durable(&mut self, token: T, incarnation: u32, lsn: Lsn) {
        match self.seat.as_mut() {
            Some(seat) => seat.engine.wait_durable(token, incarnation, lsn),
            None => self.refuse(token),
        }
    }

    /// Answers `token` with closed incarnation boundaries strictly after
    /// `since` on the active engine, or refuses.
    pub fn boundaries(&mut self, token: T, since: Option<u32>) {
        match self.seat.as_mut() {
            Some(seat) => seat.engine.boundaries(token, since),
            None => self.refuse(token),
        }
    }

    /// Ends a subscription on the engine, or refuses: a subscription on an
    /// engine that is gone has already been told it ended.
    pub fn unsubscribe(&mut self, token: T, key: &[u8]) {
        match self.seat.as_mut() {
            Some(seat) => seat.engine.unsubscribe(token, key),
            None => self.refuse(token),
        }
    }

    /// The next outcome to deliver: the member's own answers first, then
    /// the engine's.
    pub fn next_outcome(&mut self) -> Option<(T, Outcome<A>)> {
        self.next_released()
            .map(|(token, outcome, _, _)| (token, outcome))
    }

    /// The next outcome to deliver, paired with the applied incarnation and
    /// release promise metadata.
    pub fn next_released(&mut self) -> Option<(T, Outcome<A>, u32, Release)> {
        if let Some(o) = self.answers.pop_front() {
            return Some(o);
        }
        let seat = self.seat.as_mut()?;
        let inc = seat.engine.incarnation();
        seat.engine
            .next_released()
            .map(|(token, outcome, release)| (token, outcome, inc, release))
    }
}

fn refusal_release() -> Release {
    Release {
        promise: Promise::Durable,
        durable_through: Lsn::ZERO,
    }
}

/// Judges a resume mark's run token against `replica`'s in-memory log without
/// reading disk.
fn judge_group(
    replica: &Replica,
    current: Option<zr_core::Run>,
    mark: Mark,
) -> crate::engine::Judgement {
    use crate::engine::Judgement;
    let Some(tok) = mark.run else {
        return Judgement::Exact;
    };
    let head = replica.head();
    let base = replica.base();
    // Row 0: verify the token's floor against the replica's in-memory log.
    if tok.floor > head {
        return Judgement::Changed;
    }
    if tok.floor > Lsn::ZERO && tok.hash != 0 && tok.floor >= base {
        match replica.chain_hash_at(tok.floor) {
            Some(h) if h == tok.hash => {}
            Some(_) => return Judgement::Changed,
            None if tok.floor == base => {}
            None => return Judgement::Changed,
        }
    }
    let p = mark.lsn();
    // A single-node token presented at a group member is judged by rows 0 and 2 alone.
    if !tok.kind.is_group() {
        return if p <= tok.floor {
            Judgement::Exact
        } else {
            Judgement::Changed
        };
    }
    // At LAST_VIEW, rows 1 and 3 are not used for a ViewRelaxed token because
    // a single-replica group can restart and lead LAST_VIEW again.
    if tok.kind == zr_core::RunKind::ViewRelaxed && tok.id == zr_cluster::LAST_VIEW {
        return if p <= tok.floor {
            Judgement::Exact
        } else {
            Judgement::Changed
        };
    }
    // Row 1: same view as the current primary engine. Require the token's
    // kind, floor, and chain hash to match so a restored single-replica group
    // that re-enters view 1 at a different floor never skips replaced records.
    if tok.id == replica.view() {
        return match current {
            Some(cur) if (tok.kind, tok.floor, tok.hash) == (cur.kind, cur.floor, cur.hash) => {
                Judgement::Exact
            }
            Some(_) => Judgement::Changed,
            None => Judgement::Exact,
        };
    }
    // Row 2: at or before the token's verified floor.
    if p <= tok.floor {
        return Judgement::Exact;
    }
    // Row S: under strict durability, only committed records are pushed.
    if tok.kind == zr_core::RunKind::ViewStrict {
        return Judgement::Exact;
    }
    // Row 3: the batch holding P was prepared in view V.
    if replica.view_at(p) == Some(tok.id) {
        return Judgement::Exact;
    }
    // Row 4: gap at the last position held in view V up to min(P, head), or at F.
    let gap = replica
        .last_in_view(tok.id, tok.floor, p)
        .unwrap_or(tok.floor);
    Judgement::Gap(gap)
}

/// Computes both the active leader hint (when known from normal primary/backup
/// state) and the committed-record [`RefusalRoute`] built from that exact same
/// leader so `refusal.leader` and `route.address` can never diverge.
fn committed_route_with_leader(replica: &Replica) -> (Option<u16>, RefusalRoute) {
    let role = replica.role();
    let member_role = replica.member_role();
    let own = matches!(role, Role::Primary | Role::Backup) && member_role == MemberRole::Member;
    let (leader, view) = match role {
        Role::Primary | Role::Backup => (replica.leader(), Some(replica.view())),
        Role::ViewChange | Role::Recovering | Role::Stopped => (None, None),
    };
    (
        leader,
        committed_route_from_record(replica.group_record(), own, leader, view),
    )
}

/// Builds a [`RefusalRoute`] strictly from `record`'s committed
/// [`AddressUse::Client`] entries.
fn committed_route_from_record(
    record: &GroupRecord,
    own: bool,
    leader: Option<u16>,
    view: Option<u64>,
) -> RefusalRoute {
    let any_client_addr = record
        .members
        .iter()
        .any(|m| m.address(AddressUse::Client).is_some());
    let mut route = RefusalRoute::default()
        .with_epoch(u64::from(record.epoch))
        .with_own(own);
    if let (Some(_), Some(v)) = (leader, view)
        && v != u64::MAX
    {
        route = route.with_view(v);
    }
    if any_client_addr {
        if let Some(l) = leader
            && let Some(addr) = record.members.address_of(l, AddressUse::Client)
            && !addr.is_empty()
        {
            route = route.with_address(addr);
        }
        let members = record
            .members
            .iter()
            .map(|m| {
                (
                    m.node,
                    m.address(AddressUse::Client).unwrap_or("").to_string(),
                )
            })
            .collect();
        route = route.with_members(members);
    }
    route
}

/// Attaches `partition`, the matching `leader`, and committed `route` to a
/// [`RefusalCode::NotLeader`] refusal when not already populated.
fn enrich_not_leader(
    refusal: &mut Refusal,
    partition: PartitionId,
    leader: Option<u16>,
    route: &RefusalRoute,
) {
    if refusal.code != RefusalCode::NotLeader {
        return;
    }
    if refusal.partition.is_none() {
        refusal.partition = Some(partition);
    }
    if refusal.route.is_none() && !route.is_empty() {
        refusal.leader = leader;
        refusal.route = Some(Box::new(route.clone()));
    }
}

/// What a request is refused with while a replica has no engine.
fn refusal_of_state(role: Role, leader: Option<u16>) -> Refusal {
    match role {
        Role::Primary => {
            let mut r = Refusal::new(
                RefusalCode::Overloaded,
                "the primary is still taking over the partition",
            );
            r.retry_after_ms = TAKING_OVER_MS;
            r
        }
        Role::Stopped => Refusal::new(RefusalCode::Stopped, "the replica has stopped"),
        Role::Backup => Refusal::not_leader(leader, "this replica is a backup"),
        Role::ViewChange | Role::Recovering => {
            Refusal::not_leader(None, "the group is choosing a primary")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use zr_cluster::{
        AreaMark, Body, Boot, Config, GroupArea, GroupRecord, Member as GroupMember, MemberAddress,
        Members, Message,
    };
    use zr_core::{LogError, LogReader, Lsn, RefusalCode};
    use zr_testkit::Ledger;
    use zr_testkit::ledger::{Command, Query};
    use zr_wal::SuperblockState;

    use super::*;

    struct EmptyReader;

    impl LogReader for EmptyReader {
        fn last(&self) -> Lsn {
            Lsn::ZERO
        }

        fn read(
            &mut self,
            from: Lsn,
            _max: usize,
            _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
        ) -> Result<Lsn, LogError> {
            Ok(from)
        }

        fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
            Ok(())
        }
    }

    fn empty_open() -> OpenReader {
        Arc::new(|| Ok(Box::new(EmptyReader)))
    }

    fn fresh_superblock(cluster_id: u64, partition: u32, view: u64) -> SuperblockState {
        SuperblockState {
            cluster_id,
            partition,
            view,
            voted_view: view,
            commit_lsn: Lsn::ZERO,
            commit_chain_hash: 0,
            base: Lsn::ZERO,
            base_chain_hash: 0,
            recovering: false,
            exposed: false,
            q_rec: 0,
            incarnation: 0,
            incarnation_at: 0,
            read_only_fence: Default::default(),
        }
    }

    fn addressed_members(include_client_on_node2: bool) -> Members {
        let m0 = GroupMember::new(
            0,
            0,
            vec![
                MemberAddress::new(AddressUse::Peer, "127.0.0.1:7100").unwrap(),
                MemberAddress::new(AddressUse::Client, "127.0.0.1:7200").unwrap(),
                MemberAddress::new(AddressUse::Admin, "127.0.0.1:7300").unwrap(),
            ],
        )
        .unwrap();
        let m1 = GroupMember::new(
            1,
            0,
            vec![
                MemberAddress::new(AddressUse::Peer, "127.0.0.1:7101").unwrap(),
                MemberAddress::new(AddressUse::Client, "127.0.0.1:7201").unwrap(),
                MemberAddress::new(AddressUse::Admin, "127.0.0.1:7301").unwrap(),
            ],
        )
        .unwrap();
        let mut addrs2 = vec![MemberAddress::new(AddressUse::Peer, "127.0.0.1:7102").unwrap()];
        if include_client_on_node2 {
            addrs2.push(MemberAddress::new(AddressUse::Client, "127.0.0.1:7202").unwrap());
        }
        let m2 = GroupMember::new(2, 0, addrs2).unwrap();
        Members::from_vec(vec![m0, m1, m2]).unwrap()
    }

    fn make_replica_with_out(
        node: u16,
        view: u64,
        members: Option<Members>,
        learner: bool,
    ) -> (Replica, Vec<zr_cluster::Output>) {
        let mut cfg = Config::new(7, 3, node, 3, 1 + u64::from(node));
        let mut out = Vec::new();
        let boot = if let Some(list) = members {
            let record = GroupRecord::formation(list.clone());
            let area = if learner {
                GroupArea::new_learner(node, 42, record).unwrap()
            } else {
                GroupArea {
                    role: MemberRole::Member,
                    mark: AreaMark::None,
                    node,
                    stint: 0,
                    record,
                }
            };
            cfg.members = Some(list.as_slice().to_vec());
            Boot {
                superblock: Some(fresh_superblock(7, 3, view)),
                area: Some(area.to_arc()),
                batches: Vec::new(),
                repairs: true,
            }
        } else {
            Boot {
                superblock: Some(fresh_superblock(7, 3, view)),
                area: None,
                batches: Vec::new(),
                repairs: true,
            }
        };
        let replica = Replica::new(cfg, boot, 1_000, &mut out).unwrap();
        (replica, out)
    }

    fn make_replica(node: u16, view: u64, members: Option<Members>, learner: bool) -> Replica {
        make_replica_with_out(node, view, members, learner).0
    }

    fn elect_three(members: Option<Members>, start_view: u64) -> ([Replica; 3], u64) {
        let (r0, o0) = make_replica_with_out(0, start_view, members.clone(), false);
        let (r1, o1) = make_replica_with_out(1, start_view, members.clone(), false);
        let (r2, o2) = make_replica_with_out(2, start_view, members, false);
        let mut reps = [r0, r1, r2];
        let mut outs = [o0, o1, o2];
        let mut now = 1_000u64;
        for _ in 0..80 {
            let mut msgs = Vec::new();
            for i in 0..3 {
                let mut cur = std::mem::take(&mut outs[i]);
                while !cur.is_empty() {
                    let mut next = Vec::new();
                    for item in cur.drain(..) {
                        match item {
                            zr_cluster::Output::Send { to, message } => msgs.push((to, message)),
                            zr_cluster::Output::Disk(_) => {
                                reps[i].disk_done(now, zr_cluster::DiskDone::Done, &mut next);
                            }
                            _ => {}
                        }
                    }
                    cur = next;
                }
            }
            for (to, msg) in msgs {
                if let Some(target) = reps.get_mut(usize::from(to)) {
                    target.receive(now, msg, &mut outs[usize::from(to)]);
                }
            }
            let primaries = reps.iter().filter(|r| r.role() == Role::Primary).count();
            let backups = reps.iter().filter(|r| r.role() == Role::Backup).count();
            if primaries == 1 && backups == 2 {
                return (reps, now);
            }
            now += 50_000_000;
            for i in 0..3 {
                reps[i].tick(now, &mut outs[i]);
            }
        }
        panic!("3-node test group failed to elect primary and backups");
    }

    #[test]
    fn committed_route_uses_only_client_addresses_from_record() {
        let members = addressed_members(false);
        let (mut reps, _) = elect_three(Some(members), 0);
        let primary_idx = reps
            .iter()
            .position(|r| r.role() == Role::Primary)
            .expect("elected primary");
        let backup_idx = reps
            .iter()
            .position(|r| r.role() == Role::Backup)
            .expect("elected backup");
        let replica = &mut reps[backup_idx];
        let view = replica.view();
        assert_eq!(replica.leader(), Some(primary_idx as u16));

        let cfg = EngineConfig {
            partition: 3,
            ..EngineConfig::default()
        };
        let mut member: Member<Ledger, u64> = Member::new(cfg, ReadPoint::new(), empty_open());
        let mut out = Vec::new();
        member.after(replica, &mut out, &mut |_, _| {});

        member.command(1, &Caller::key(b"a"), None, Command::Deposit(1));
        let (_, outcome) = member.next_outcome().expect("backup refuses command");
        let Outcome::Refused(refusal) = outcome else {
            panic!("expected Refused, got {outcome:?}");
        };
        assert_eq!(refusal.code, RefusalCode::NotLeader);
        assert_eq!(refusal.leader, Some(primary_idx as u16));
        assert_eq!(refusal.partition, Some(3));
        let route = refusal.route.expect("committed route attached");
        assert!(route.own);
        assert_eq!(route.epoch, Some(0));
        assert_eq!(route.view, Some(view));
        let expected_addr = match primary_idx {
            0 => Some("127.0.0.1:7200"),
            1 => Some("127.0.0.1:7201"),
            _ => None,
        };
        assert_eq!(route.address.as_deref(), expected_addr);
        assert_eq!(
            route.members,
            vec![
                (0, "127.0.0.1:7200".to_string()),
                (1, "127.0.0.1:7201".to_string()),
                (2, String::new()),
            ]
        );

        // When a member without a client address leads (node 2 in view 2),
        // `route.address` is omitted while committed `route.members` remain.
        let (reps_v2, _) = elect_three(Some(addressed_members(false)), 1);
        let backup_v2 = reps_v2
            .iter()
            .find(|r| r.role() == Role::Backup)
            .expect("backup in view 2");
        assert_eq!(backup_v2.leader(), Some(2));
        let route_v2 = Member::<Ledger, u64>::committed_route(backup_v2);
        assert!(route_v2.own);
        assert_eq!(route_v2.view, Some(backup_v2.view()));
        assert_eq!(route_v2.address, None);
        assert_eq!(route_v2.members.len(), 3);
    }

    #[test]
    fn committed_route_unaddressed_group_keeps_members_empty_for_index_fallback() {
        let (mut reps, _) = elect_three(None, 0);
        let primary_idx = reps
            .iter()
            .position(|r| r.role() == Role::Primary)
            .expect("elected primary");
        let backup_idx = reps
            .iter()
            .position(|r| r.role() == Role::Backup)
            .expect("elected backup");
        let replica = &mut reps[backup_idx];
        let view = replica.view();

        let cfg = EngineConfig {
            partition: 3,
            ..EngineConfig::default()
        };
        let mut member: Member<Ledger, u64> = Member::new(cfg, ReadPoint::new(), empty_open());
        let mut out = Vec::new();
        member.after(replica, &mut out, &mut |_, _| {});

        member.command(1, &Caller::key(b"a"), None, Command::Deposit(1));
        let (_, outcome) = member.next_outcome().expect("backup refuses command");
        let Outcome::Refused(refusal) = outcome else {
            panic!("expected Refused, got {outcome:?}");
        };
        assert_eq!(refusal.code, RefusalCode::NotLeader);
        assert_eq!(refusal.leader, Some(primary_idx as u16));
        assert_eq!(refusal.partition, Some(3));
        let route = refusal.route.expect("route carries epoch/view/own");
        assert!(route.own);
        assert_eq!(route.epoch, Some(0));
        assert_eq!(route.view, Some(view));
        assert_eq!(route.address, None);
        assert!(route.members.is_empty());
    }

    #[test]
    fn committed_route_view_change_and_learner_mark_own_false() {
        let members = addressed_members(true);
        let learner = make_replica(5, 0, Some(members.clone()), true);
        let learner_route = Member::<Ledger, u64>::committed_route(&learner);
        assert!(!learner_route.own);
        assert_eq!(learner_route.epoch, Some(0));
        assert_eq!(learner_route.members.len(), 3);

        // Fresh multi-node member starts in ViewChange until a view forms.
        let mut backup = make_replica(1, 0, Some(members), false);
        let mut out = Vec::new();
        backup.tick(10_000_000_000, &mut out);
        assert_eq!(backup.role(), Role::ViewChange);
        let cfg = EngineConfig {
            partition: 3,
            ..EngineConfig::default()
        };
        let mut member: Member<Ledger, u64> = Member::new(cfg, ReadPoint::new(), empty_open());
        member.after(&mut backup, &mut out, &mut |_, _| {});
        member.command(1, &Caller::key(b"a"), None, Command::Deposit(1));
        let (_, outcome) = member.next_outcome().expect("view-change refuses");
        let Outcome::Refused(refusal) = outcome else {
            panic!("expected Refused, got {outcome:?}");
        };
        assert_eq!(refusal.code, RefusalCode::NotLeader);
        assert_eq!(refusal.leader, None);
        let route = refusal.route.expect("route carries committed members");
        assert!(!route.own);
        assert_eq!(route.epoch, Some(0));
        assert_eq!(route.view, None);
        assert_eq!(route.address, None);
        assert_eq!(route.members.len(), 3);
    }

    #[test]
    fn primary_after_does_not_populate_refusal_route_cache() {
        let (mut reps, _) = elect_three(Some(addressed_members(true)), 0);
        let primary_idx = reps
            .iter()
            .position(|r| r.role() == Role::Primary)
            .expect("elected primary");
        let primary = &mut reps[primary_idx];
        assert_eq!(primary.role(), Role::Primary);
        let cfg = EngineConfig {
            partition: 3,
            ..EngineConfig::default()
        };
        let mut member: Member<Ledger, u64> = Member::new(cfg, ReadPoint::new(), empty_open());
        let mut out = Vec::new();
        member.after(primary, &mut out, &mut |_, _| {});
        assert!(member.refusal_route_cache.is_none());
    }

    #[test]
    fn step_down_attaches_committed_route_to_not_leader_outcomes() {
        let members = addressed_members(true);
        let (mut reps, now) = elect_three(Some(members), 0);
        let primary_idx = reps
            .iter()
            .position(|r| r.role() == Role::Primary)
            .expect("elected primary");
        let other = if primary_idx == 0 { 1u16 } else { 0u16 };
        let primary = &mut reps[primary_idx];
        let cur_view = primary.view();
        assert_eq!(primary.role(), Role::Primary);
        let cfg = EngineConfig {
            partition: 3,
            ..EngineConfig::default()
        };
        let mut member: Member<Ledger, u64> = Member::new(cfg, ReadPoint::new(), empty_open());
        let mut out = Vec::new();
        member.after(primary, &mut out, &mut |_, _| {});
        assert_eq!(member.wants_core(primary), Some(Lsn::ZERO));
        assert!(
            member
                .promote(primary, Core::new(Arc::new(Ledger), 3, 16, 4096), ())
                .unwrap()
        );

        member.subscribe(11, b"a");
        member.after(primary, &mut out, &mut |_, _| {});
        assert!(matches!(
            member.next_outcome(),
            Some((11, Outcome::Subscribed { .. }))
        ));

        member.command(10, &Caller::key(b"a"), None, Command::Deposit(5));
        member.after(primary, &mut out, &mut |_, _| {});

        // Force view change so the primary steps down while command 10 and sub 11 are active.
        primary.receive(
            now + 1_000,
            Message::new(7, 3, other, cur_view + 1, Body::StartViewChange),
            &mut out,
        );
        assert_ne!(primary.role(), Role::Primary);
        member.after(primary, &mut out, &mut |_, _| {});

        let mut saw_refused = false;
        let mut saw_ended = false;
        while let Some((tok, outcome)) = member.next_outcome() {
            match (tok, outcome) {
                (10, Outcome::Refused(r)) => {
                    assert_eq!(r.code, RefusalCode::NotLeader);
                    assert_eq!(r.partition, Some(3));
                    let route = r.route.expect("step-down refusal carries route");
                    assert_eq!(route.epoch, Some(0));
                    assert_eq!(route.members.len(), 3);
                    saw_refused = true;
                }
                (11, Outcome::Ended { refusal, .. }) => {
                    assert_eq!(refusal.code, RefusalCode::NotLeader);
                    assert_eq!(refusal.partition, Some(3));
                    let route = refusal.route.expect("step-down ended carries route");
                    assert_eq!(route.epoch, Some(0));
                    assert_eq!(route.members.len(), 3);
                    saw_ended = true;
                }
                _ => {}
            }
        }
        assert!(saw_refused && saw_ended);
    }

    #[test]
    fn read_failed_on_step_down_to_backup_syncs_leader_with_committed_route() {
        // Case 1: primary with pending read-barrier query steps straight to Backup on StartView.
        let members = addressed_members(true);
        let (mut reps, now) = elect_three(Some(members), 0);
        let primary_idx = reps
            .iter()
            .position(|r| r.role() == Role::Primary)
            .expect("elected primary");
        let primary = &mut reps[primary_idx];
        let cur_view = primary.view();
        let next_view = cur_view + 1;
        let new_leader = (next_view % 3) as u16;
        assert_ne!(usize::from(new_leader), primary_idx);

        let cfg = EngineConfig {
            partition: 3,
            ..EngineConfig::default()
        };
        let mut member: Member<Ledger, u64> = Member::new(cfg, ReadPoint::new(), empty_open());
        let mut out = Vec::new();
        member.after(primary, &mut out, &mut |_, _| {});
        assert!(
            member
                .promote(primary, Core::new(Arc::new(Ledger), 3, 16, 4096), ())
                .unwrap()
        );

        member.query(
            primary,
            now + 10,
            42,
            &Caller::key(b"a"),
            None,
            Query::Balance,
            &mut out,
        );
        member.after(primary, &mut out, &mut |_, _| {});
        assert!(member.next_outcome().is_none(), "query waits on barrier");

        // Higher-view StartView drains the pending read with `leader: None` while
        // immediately entering Role::Backup with `leader == Some(new_leader)`.
        primary.receive(
            now + 1_000,
            Message::new(
                7,
                3,
                new_leader,
                next_view,
                Body::StartView {
                    commit: 0,
                    head: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                },
            ),
            &mut out,
        );
        assert_eq!(primary.role(), Role::Backup);
        assert_eq!(primary.leader(), Some(new_leader));
        member.after(primary, &mut out, &mut |_, _| {});

        let expected_addr = primary
            .group_record()
            .members
            .address_of(new_leader, AddressUse::Client)
            .expect("new leader client address")
            .to_string();
        let mut saw_query_refusal = false;
        while let Some((tok, outcome)) = member.next_outcome() {
            if tok == 42 {
                let Outcome::Refused(r) = outcome else {
                    panic!("expected NotLeader refusal for query 42, got {outcome:?}");
                };
                assert_eq!(r.code, RefusalCode::NotLeader);
                assert_eq!(r.partition, Some(3));
                assert_eq!(r.leader, Some(new_leader));
                let route = r.route.expect("read-failed refusal carries route");
                assert_eq!(route.address.as_deref(), Some(expected_addr.as_str()));
                assert_eq!(route.view, Some(next_view));
                assert_eq!(route.epoch, Some(0));
                assert!(route.own);
                assert_eq!(route.members.len(), 3);
                saw_query_refusal = true;
            }
        }
        assert!(saw_query_refusal);

        // Case 2: primary with pending read-barrier query enters ViewChange (leader unknown).
        let (mut reps2, now2) = elect_three(Some(addressed_members(true)), 0);
        let p2_idx = reps2
            .iter()
            .position(|r| r.role() == Role::Primary)
            .expect("elected primary");
        let other = if p2_idx == 0 { 1u16 } else { 0u16 };
        let p2 = &mut reps2[p2_idx];
        let v2 = p2.view();
        let mut m2: Member<Ledger, u64> = Member::new(
            EngineConfig {
                partition: 3,
                ..EngineConfig::default()
            },
            ReadPoint::new(),
            empty_open(),
        );
        let mut out2 = Vec::new();
        m2.after(p2, &mut out2, &mut |_, _| {});
        assert!(
            m2.promote(p2, Core::new(Arc::new(Ledger), 3, 16, 4096), ())
                .unwrap()
        );
        m2.query(
            p2,
            now2 + 10,
            43,
            &Caller::key(b"a"),
            None,
            Query::Balance,
            &mut out2,
        );
        m2.after(p2, &mut out2, &mut |_, _| {});
        p2.receive(
            now2 + 1_000,
            Message::new(7, 3, other, v2 + 1, Body::StartViewChange),
            &mut out2,
        );
        assert_eq!(p2.role(), Role::ViewChange);
        m2.after(p2, &mut out2, &mut |_, _| {});

        let mut saw_vc_refusal = false;
        while let Some((tok, outcome)) = m2.next_outcome() {
            if tok == 43 {
                let Outcome::Refused(r) = outcome else {
                    panic!("expected NotLeader refusal for query 43, got {outcome:?}");
                };
                assert_eq!(r.code, RefusalCode::NotLeader);
                assert_eq!(r.partition, Some(3));
                assert_eq!(r.leader, None);
                let route = r
                    .route
                    .expect("view-change read-failed refusal carries route");
                assert_eq!(route.address, None);
                assert_eq!(route.view, None);
                assert_eq!(route.epoch, Some(0));
                assert!(!route.own);
                assert_eq!(route.members.len(), 3);
                saw_vc_refusal = true;
            }
        }
        assert!(saw_vc_refusal);
    }

    #[test]
    fn stopped_leave_still_enriches_preexisting_not_leader_outcomes() {
        let (mut reps, now) = elect_three(Some(addressed_members(true)), 0);
        let primary_idx = reps
            .iter()
            .position(|r| r.role() == Role::Primary)
            .expect("elected primary");
        let other = if primary_idx == 0 { 1u16 } else { 0u16 };
        let primary = &mut reps[primary_idx];
        let cfg = EngineConfig {
            partition: 3,
            ..EngineConfig::default()
        };
        let mut member: Member<Ledger, u64> = Member::new(cfg, ReadPoint::new(), empty_open());
        let mut out = Vec::new();
        member.after(primary, &mut out, &mut |_, _| {});
        assert!(
            member
                .promote(primary, Core::new(Arc::new(Ledger), 3, 16, 4096), ())
                .unwrap()
        );

        member.subscribe(11, b"a");
        member.after(primary, &mut out, &mut |_, _| {});
        assert!(matches!(
            member.next_outcome(),
            Some((11, Outcome::Subscribed { .. }))
        ));

        // Submit an uncommitted command so a disk append is in flight, then mark
        // the mounted engine stepped down before the replica stops on disk error.
        member.command(10, &Caller::key(b"a"), None, Command::Deposit(5));
        member.after(primary, &mut out, &mut |_, _| {});
        member.engine_mut().expect("mounted").step_down(Some(other));

        primary.disk_done(now + 1_000, zr_cluster::DiskDone::Failed, &mut out);
        assert_eq!(primary.role(), Role::Stopped);
        member.after(primary, &mut out, &mut |_, _| {});

        let mut saw_refused = false;
        let mut saw_ended = false;
        while let Some((tok, outcome)) = member.next_outcome() {
            match (tok, outcome) {
                (10, Outcome::Refused(r)) => {
                    assert_eq!(r.code, RefusalCode::NotLeader);
                    assert_eq!(r.partition, Some(3));
                    assert_eq!(r.leader, None);
                    let route = r.route.expect("stopped leave still attaches route");
                    assert_eq!(route.epoch, Some(0));
                    assert!(!route.own);
                    assert_eq!(route.address, None);
                    assert_eq!(route.view, None);
                    assert_eq!(route.members.len(), 3);
                    saw_refused = true;
                }
                (11, Outcome::Ended { refusal, .. }) => {
                    assert_eq!(refusal.code, RefusalCode::NotLeader);
                    assert_eq!(refusal.partition, Some(3));
                    assert_eq!(refusal.leader, None);
                    let route = refusal.route.expect("stopped leave still attaches route");
                    assert_eq!(route.epoch, Some(0));
                    assert!(!route.own);
                    assert_eq!(route.address, None);
                    assert_eq!(route.view, None);
                    assert_eq!(route.members.len(), 3);
                    saw_ended = true;
                }
                _ => {}
            }
        }
        assert!(saw_refused && saw_ended);
    }
}
