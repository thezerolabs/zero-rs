//! A simulated group that serves an application (D345): every replica
//! runs a member of the engine beside its core, with a standby that follows
//! the committed log, and clients follow the primary from refusal to
//! refusal.
//!
//! The standby of each replica is fed only by committed batches of its own
//! store, through the replica's read point, and saves its snapshots in
//! [`CLUSTER_SNAP_DIR`] on the replica's disk. The primary builds its engine
//! from a copy of its standby or, one time in three when it has one, from
//! its newest snapshot and the log after it. The application is the
//! reference ledger. Clients send commands to four accounts, most with an
//! idempotency key; queries of a balance or of the total; and
//! subscriptions to two of the accounts. A refusal that names the primary
//! sends the next request there; a command whose outcome is unknown goes
//! again with its key; a subscription that ended resumes after the mark of
//! the last item its subscriber got.
//!
//! What clients are told is checked as it comes out (Early, Answers,
//! Stopped) and against the log the group settles on (Lost, Duplicate,
//! Invented, Answers, Diverged, Fallback, and the linearizability of
//! queries).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bytes::Bytes;
use zr_base::Rng;
use zr_base::crc::crc32c_append;
use zr_cluster::{Bounded, MemberRole, OpenReader, Output, ReadPoint, Replica, Role};
use zr_core::record::{RecordView, put_var};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Fact as MarkFact, Follow,
    IdemKey, LogReader, Lsn, Mark, Nanos, Next, PartitionId, Place, Position, Projection, Promise,
    QueryCtx, Refusal, RefusalCode, Release, SnapshotCtx, StoreError, Timer, Timestamp, ViewBatch,
    ViewRead,
};
use zr_engine::{
    Caller, CatchUpFollower, Core, Delivery, Durability, EngineConfig, Follower, Member, Outcome,
    Replica as Standby, view_checkpoint,
};
use zr_io::{Clock, SimClock, SimDisk};
use zr_testkit::Ledger;
use zr_testkit::ledger::{Answer, Balance, Command, Fact as LedgerFact, Query, Rejection, State};
use zr_wal::batch::{BatchMark, batch_records};

use super::history::{Batch, ClusterRule, History};
use super::store::{CLUSTER_SNAP_DIR, Held};
use super::{ClusterPlan, MS};
use crate::follow::{Followers, Held as FollowHeld, SINK_DIR, Slot, compare_leader_only};
use crate::history::{Rule, name};
use crate::snapshots::SnapshotFiles;

/// The accounts commands and queries go to.
const KEYS: [&[u8]; 4] = [b"a", b"b", b"c", b"d"];
/// How many clients send commands.
const WRITERS: usize = 3;
/// The accounts the subscribers follow, one each.
const FOLLOWED: [&[u8]; 2] = [b"a", b"b"];
/// How long a client waits on the answer to a command or a query before it
/// asks again elsewhere. The request stays open at the replica it went to,
/// which must still answer it.
const PATIENCE: Nanos = 300 * MS;

/// What the engines of a served group did over a run, and what the checks
/// looked at. A check that passes having looked at nothing proves nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServedCounts {
    /// Commands sent, those sent again included.
    pub commands: u64,
    /// Commands answered `Accepted`, duplicates included.
    pub accepted: u64,
    /// Commands the application rejected.
    pub rejected: u64,
    /// Requests refused.
    pub refused: u64,
    /// Commands sent again with their idempotency key.
    pub retries: u64,
    /// Commands answered as duplicates of one decided before.
    pub duplicates: u64,
    /// Queries answered.
    pub answers: u64,
    /// Items delivered to subscribers, live or caught up.
    pub items: u64,
    /// Of those, the items a catch-up delivered.
    pub caught_up: u64,
    /// Subscriptions resumed after the mark of the last item their subscriber
    /// got, on a replica other than the one that ended them.
    pub resumed: u64,
    /// Engines built on a primary.
    pub promotions: u64,
    /// Of those, the ones built from a snapshot and the log after it.
    pub from_snapshot: u64,
    /// Engines stopped because their replica left the view or stopped.
    pub step_downs: u64,
    /// Requests refused as their engine stepped down.
    pub refused_at_step_down: u64,
    /// Snapshots the standbys saved.
    pub snapshots: u64,
    /// Standbys started again from a snapshot installed from a peer.
    pub restored: u64,
    /// Outcomes checked against the records of the settled log.
    pub records: u64,
    /// Copies of the partition compared with a replay of the settled log:
    /// engines as built, standbys and engines at the end, and snapshots.
    pub states: u64,
    /// Commands answered with `Promise::Replicated` ahead of durable commit.
    pub replicated_accepted: u64,
    /// Standbys or snapshots discarded because they stood past a closed
    /// incarnation boundary.
    pub snapshots_discarded: u64,
}

/// Reference ledger wrapped so even deposits of at least 2 record and publish
/// two facts with the same total balance, exercising intra-record numbering and
/// mark resumes across failovers.
#[derive(Clone, Copy, Default)]
struct ServedLedger(Ledger);

impl App for ServedLedger {
    type Command = Command;
    type Query = Query;
    type Fact = LedgerFact;
    type Reply = Balance;
    type Answer = Answer;
    type Rejection = Rejection;
    type State = State;

    fn init(&self, partition: PartitionId) -> State {
        self.0.init(partition)
    }

    fn decide(
        &self,
        state: &State,
        command: &Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<LedgerFact>,
    ) -> Result<Balance, Rejection> {
        if let Command::Deposit(amount) = command
            && *amount >= 2
            && *amount % 2 == 0
        {
            let balance = state.balance(ctx.key);
            let Some(after) = balance.checked_add(*amount) else {
                return Err(Rejection::Refused("the balance would overflow".into()));
            };
            let half = *amount / 2;
            facts.push(LedgerFact::Deposited(half));
            facts.push(LedgerFact::Deposited(*amount - half));
            return Ok(Balance(after));
        }
        self.0.decide(state, command, ctx, facts)
    }

    fn apply(&self, state: &mut State, fact: &LedgerFact, ctx: &mut ApplyCtx<'_>) {
        self.0.apply(state, fact, ctx);
    }

    fn query(&self, state: &State, query: &Query, ctx: &QueryCtx<'_>) -> Answer {
        self.0.query(state, query, ctx)
    }

    fn publish(&self, key: &[u8], fact: &LedgerFact, out: &mut zr_core::Publish<'_>) {
        self.0.publish(key, fact, out);
    }

    fn on_timer(&self, state: &State, timer: &Timer) -> Option<Command> {
        self.0.on_timer(state, timer)
    }

    fn encode_fact(&self, fact: &LedgerFact, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        self.0.encode_fact(fact, ctx, out);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<LedgerFact>, CodecError> {
        self.0.decode_fact(bytes, ctx)
    }

    fn encode_reply(&self, reply: &Balance, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        self.0.encode_reply(reply, ctx, out);
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Balance>, CodecError> {
        self.0.decode_reply(bytes, ctx)
    }

    fn snapshot(&self, state: &State, ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        self.0.snapshot(state, ctx, out)
    }

    fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<State, CodecError> {
        self.0.restore(bytes, ctx)
    }

    fn erases<'a>(&self, fact: &'a LedgerFact) -> Option<&'a [u8]> {
        self.0.erases(fact)
    }
}

/// Adapts a `Projection<Ledger>` to `Projection<ServedLedger>`.
struct ServedProjection(Box<dyn Projection<Ledger>>);

impl Projection<ServedLedger> for ServedProjection {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn project(
        &mut self,
        lsn: Lsn,
        at: Timestamp,
        key: &[u8],
        fact: &LedgerFact,
        out: &mut ViewBatch,
    ) {
        self.0.project(lsn, at, key, fact, out);
    }

    fn project_read(
        &mut self,
        view: &dyn ViewRead,
        lsn: Lsn,
        at: Timestamp,
        key: &[u8],
        fact: &LedgerFact,
        out: &mut ViewBatch,
    ) -> Result<(), StoreError> {
        self.0.project_read(view, lsn, at, key, fact, out)
    }
}

/// Converts a [`ServedLedger`] outcome into a [`Ledger`] outcome; both apps
/// share identical reply, answer, and rejection types.
fn ledger_outcome(outcome: Outcome<ServedLedger>) -> Outcome<Ledger> {
    match outcome {
        Outcome::Accepted {
            position,
            reply,
            duplicate,
        } => Outcome::Accepted {
            position,
            reply,
            duplicate,
        },
        Outcome::Rejected(rejection) => Outcome::Rejected(rejection),
        Outcome::Answer { position, answer } => Outcome::Answer { position, answer },
        Outcome::Signalled => Outcome::Signalled,
        Outcome::Subscribed { mark } => Outcome::Subscribed { mark },
        Outcome::Unsubscribed => Outcome::Unsubscribed,
        Outcome::Push { key, place, body } => Outcome::Push { key, place, body },
        Outcome::Lagged { key, position } => Outcome::Lagged { key, position },
        Outcome::Ended { key, refusal } => Outcome::Ended { key, refusal },
        Outcome::Durable {
            incarnation,
            position,
        } => Outcome::Durable {
            incarnation,
            position,
        },
        Outcome::Boundaries(list) => Outcome::Boundaries(list),
        Outcome::ReplyErased { position } => Outcome::ReplyErased { position },
        Outcome::Refused(refusal) => Outcome::Refused(refusal),
        _ => Outcome::Refused(Refusal::new(RefusalCode::Internal, "unexpected outcome")),
    }
}

/// What runs beside one replica while it is up.
struct Host {
    member: Member<ServedLedger, u64>,
    standby: Standby<ServedLedger>,
    open: OpenReader,
    /// Read point used by local `EveryNode` sinks (mirrors `member.point()`
    /// unless `plant_backup_sink_reads_head` is enabled on a backup).
    sink_point: ReadPoint,
    /// Views and sinks following this replica's log.
    slots: Vec<Slot<ServedLedger>>,
    /// The catch-ups of the engine, while the replica has one.
    catch_up: Option<CatchUpFollower<u64>>,
    /// Number of peer snapshot installs (`Replica::counters().installed`) this
    /// standby has already restored from.
    installed_seen: u64,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Does {
    Writes,
    Reads,
    /// Follows the account `FOLLOWED[k]`.
    Follows(usize),
}

/// A command to send again with its idempotency key.
#[derive(Clone)]
struct Again {
    key: Vec<u8>,
    idem: IdemKey,
    command: Command,
    promise: Promise,
}

struct Client {
    does: Does,
    /// The replica it asks next.
    target: usize,
    /// The request it waits on, and since when.
    open: Option<(u64, Nanos)>,
    /// It asks nothing before this time.
    wait: Nanos,
    /// A command whose outcome is not known, to send again.
    again: Option<Again>,
    /// A follower's subscription in place.
    subscribed: Option<u64>,
    /// Where a follower's first subscription started.
    first: Option<Lsn>,
    /// The place of the last item a follower got, or where its first
    /// subscription started.
    last: Option<Place>,
    /// The incarnation of `last`, used when an opt-in replicated follower
    /// resumes across an incarnation change.
    last_incarnation: Option<u32>,
    /// The body of the last item a follower got at `last`, if `last` came from a push.
    last_body: Option<Bytes>,
    /// Tracks the follower's resume mark and run token across failovers.
    follow: Follow,
    /// Whether the follower's next subscription resumes after `follow.mark()`.
    resume: bool,
    /// Index into `Served::resumes` for the active resumed subscription waiting
    /// on its first push or immediate `Lagged`.
    active_resume: Option<usize>,
    /// The replica whose engine ended the follower's last subscription.
    ended_at: Option<usize>,
}

impl Client {
    fn waits_on(&self, token: u64) -> bool {
        self.open.is_some_and(|(open, _)| open == token)
    }
}

#[derive(Clone)]
pub(crate) enum What {
    Command {
        key: Vec<u8>,
        principal: Vec<u8>,
        tenant: Vec<u8>,
        idem: Option<IdemKey>,
        command: Command,
        promise: Promise,
    },
    Query {
        key: Vec<u8>,
        principal: Vec<u8>,
        tenant: Vec<u8>,
        after: Option<Lsn>,
        after_incarnation: Option<u32>,
        query: Query,
        promise: Promise,
    },
    Subscribe {
        key: Vec<u8>,
        after: Option<Mark>,
        after_incarnation: Option<u32>,
        promise: Promise,
    },
    WaitDurable {
        incarnation: u32,
        lsn: Lsn,
    },
    Boundaries {
        since: Option<u32>,
    },
}

impl What {
    fn requested_promise(&self) -> Promise {
        match self {
            What::Command { promise, .. }
            | What::Query { promise, .. }
            | What::Subscribe { promise, .. } => *promise,
            What::WaitDurable { .. } | What::Boundaries { .. } => Promise::Durable,
        }
    }

    fn explicit_position(&self) -> Option<(u32, u64)> {
        match self {
            What::Query {
                after: Some(lsn),
                after_incarnation: Some(inc),
                ..
            } => Some((*inc, lsn.0)),
            What::Subscribe {
                after: Some(mark),
                after_incarnation: Some(inc),
                ..
            } => Some((*inc, mark.lsn().0)),
            What::WaitDurable { incarnation, lsn } => Some((*incarnation, lsn.0)),
            _ => None,
        }
    }
}

/// A request a replica holds, or a subscription in place.
struct Asked {
    /// Built-in client index, or `None` for requests submitted directly by a
    /// test scenario.
    client: Option<usize>,
    node: usize,
    what: What,
    /// When it was asked, in the order of events.
    invoked: u64,
    /// A subscription in place.
    live: bool,
}

/// A command acknowledged.
struct Told {
    token: u64,
    key: Vec<u8>,
    idem: Option<IdemKey>,
    command: Command,
    /// Encoded caller scope (`varint(len(tenant)) || tenant || principal`) for
    /// keyed commands; empty when unkeyed.
    scope: Vec<u8>,
    /// Whether it owns a record: a command with no idempotency key that
    /// causes no facts, as a touch, writes none, and is acknowledged at the
    /// position it was decided at.
    owns: bool,
    position: Lsn,
    balance: Balance,
    reply: Vec<u8>,
    duplicate: bool,
    /// When it was answered, in the order of events.
    answered: u64,
    /// Incarnation in which the answer was released.
    incarnation: u32,
    /// Strongest promise reached at release (`Durable` or `Replicated`).
    promise: Promise,
}

/// A command rejected by the application.
struct RejectedCmd {
    token: u64,
    key: Vec<u8>,
    command: Command,
    rejection: Rejection,
    invoked: u64,
    commit_at_answer: Lsn,
    incarnation: u32,
    promise: Promise,
}

/// A query answered.
struct Answered {
    token: u64,
    key: Vec<u8>,
    query: Query,
    position: Lsn,
    answer: Answer,
    invoked: u64,
    incarnation: u32,
    promise: Promise,
}

/// An item delivered.
struct Got {
    client: usize,
    token: u64,
    key: Bytes,
    place: Place,
    body: Bytes,
    incarnation: u32,
    promise: Promise,
}

/// Observed outcome of a request carrying an explicit `(incarnation, position)`
/// checked by [`ClusterRule::NoStalePosition`].
struct StalePositionCheck {
    token: u64,
    req_incarnation: u32,
    req_lsn: u64,
    engine_incarnation: u32,
    answered: bool,
    refusal_code: Option<RefusalCode>,
    refusal_incarnation: Option<u32>,
    refusal_boundary: Option<Lsn>,
}

/// A copy of the partition, to compare with a replay of the settled log.
struct Copy {
    at: Lsn,
    bytes: Vec<u8>,
    rule: Rule,
    what: String,
}

/// One resumed subscription observed in simulation, to verify that no resume
/// ever continues past a record the subscriber did not actually have.
struct ResumedCheck {
    token: u64,
    key: Vec<u8>,
    asked: Place,
    last_body: Option<Bytes>,
    first_push: Option<(Place, Bytes)>,
    read_state: bool,
}

/// The engine side of a served group.
pub(crate) struct Served {
    app: Arc<ServedLedger>,
    cfg: EngineConfig,
    rng: Rng,
    disks: Vec<SimDisk>,
    files: Vec<SnapshotFiles>,
    followers: Option<Followers<Ledger>>,
    follower_skipped: Vec<Vec<bool>>,
    follower_settled: Vec<Lsn>,
    /// A standby saves a snapshot once it has applied this many records
    /// since its last one.
    every: u64,
    /// Node number for each slot index in `hosts`.
    node_ids: Vec<u16>,
    /// Slot index for each node number.
    slot_of: BTreeMap<u16, usize>,
    /// Last known membership stint for each slot index.
    stints: Vec<u64>,
    hosts: Vec<Option<Host>>,
    clients: Vec<Client>,
    asked: BTreeMap<u64, Asked>,
    /// Final outcomes captured for requests submitted directly (`client: None`).
    direct: BTreeMap<u64, (Outcome<Ledger>, u32, Release)>,
    next_token: u64,
    next_idem: u128,
    told: Vec<Told>,
    rejected: Vec<RejectedCmd>,
    answered: Vec<Answered>,
    got: Vec<Got>,
    stale_checks: Vec<StalePositionCheck>,
    resumes: Vec<ResumedCheck>,
    copies: Vec<Copy>,
    /// Whether built-in served clients mix opt-in `Promise::Replicated`
    /// requests alongside default `Promise::Durable` requests.
    memory_acks: bool,
    /// For each `(node_id, stint)`, the batches its store has made durable and
    /// holds: first position and chain hash.
    held: BTreeMap<(u16, u64), BTreeMap<u64, u64>>,
    /// For each `(node_id, stint)`, the batches it held when it lost its disk.
    lost: BTreeMap<(u16, u64), BTreeSet<(u64, u64)>>,
    /// For each `(node_id, stint)`, the highest durable snapshot/release base.
    durable_base: BTreeMap<(u16, u64), u64>,
    /// For each `(node_id, stint)`, the highest durable base when its disk was
    /// lost whole.
    lost_base: BTreeMap<(u16, u64), u64>,
    /// The batches found durable on a quorum of `epoch`'s member list:
    /// `(epoch, first, chain_hash)`.
    durable: BTreeSet<(u32, u64, u64)>,
    /// The time, as the group's clock reads it.
    now: Nanos,
    counts: ServedCounts,
    notes: Vec<String>,
    digest: u64,
    /// Planted defect: on the next failover promotion with existing account
    /// state, promote with an empty core so a command decides before catch-up.
    plant_early_promote_decision: bool,
    /// Planted defect: expose `replica.head()` instead of `replica.readable()`
    /// to backup `EveryNode` sinks so uncommitted records can be delivered.
    plant_backup_sink_reads_head: bool,
}

/// The position an outcome carries, if it carries one.
fn position(outcome: &Outcome<ServedLedger>) -> Option<Lsn> {
    match outcome {
        Outcome::Accepted { position, .. }
        | Outcome::Answer { position, .. }
        | Outcome::Lagged { position, .. }
        | Outcome::Durable { position, .. }
        | Outcome::ReplyErased { position } => Some(position.lsn),
        Outcome::Subscribed { mark } => Some(mark.lsn()),
        Outcome::Push { place, .. } => Some(place.lsn()),
        _ => None,
    }
}

/// Encodes a caller's idempotency scope as `varint(len(tenant)) || tenant || principal`.
fn encode_scope(tenant: &[u8], principal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + tenant.len() + principal.len());
    put_var(&mut out, tenant.len() as u64);
    out.extend_from_slice(tenant);
    out.extend_from_slice(principal);
    out
}

/// Whether `record` is the record of a command with this routing key,
/// idempotency key, caller scope (or a legacy version-1 record without one),
/// and stored reply.
fn is_record_of(
    record: &[u8],
    key: &[u8],
    idem: Option<IdemKey>,
    scope: &[u8],
    reply: &[u8],
) -> bool {
    RecordView::parse(record).is_ok_and(|view| {
        view.body.is_none()
            && view.key == key
            && view.idem == idem
            && (idem.is_none()
                || (view.reply == reply && view.scope.is_none_or(|actual| actual == scope)))
    })
}

impl Served {
    /// The engine side of a group on `disks`, one per slot in `node_ids`
    /// (`initial_active` leading slots are the formation members), with choices
    /// drawn from `seed`, whose standbys save a snapshot every `every` records.
    pub(crate) fn new(
        seed: u64,
        disks: Vec<SimDisk>,
        node_ids: Vec<u16>,
        initial_active: usize,
        every: u64,
        memory_acks: bool,
    ) -> Served {
        let n = disks.len();
        let active = if n == 0 {
            0
        } else {
            initial_active.clamp(1, n)
        };
        let mut rng = Rng::new(seed);
        let roles = (0..WRITERS)
            .map(|_| Does::Writes)
            .chain([Does::Reads])
            .chain((0..FOLLOWED.len()).map(Does::Follows));
        let clients = roles
            .map(|does| Client {
                does,
                target: rng.below(active as u64) as usize,
                open: None,
                wait: 0,
                again: None,
                subscribed: None,
                first: None,
                last: None,
                last_incarnation: None,
                last_body: None,
                follow: Follow::new(),
                resume: false,
                active_resume: None,
                ended_at: None,
            })
            .collect();
        let files = disks
            .iter()
            .map(|d| SnapshotFiles::new(d.clone(), CLUSTER_SNAP_DIR.to_string()))
            .collect();
        let slot_of: BTreeMap<u16, usize> = node_ids
            .iter()
            .enumerate()
            .map(|(slot, &id)| (id, slot))
            .collect();
        Served {
            app: Arc::new(ServedLedger(Ledger)),
            cfg: EngineConfig::default(),
            rng,
            disks,
            node_ids,
            slot_of,
            stints: vec![0; n],
            hosts: (0..n).map(|_| None).collect(),
            files,
            followers: None,
            follower_skipped: vec![Vec::new(); n],
            follower_settled: Vec::new(),
            every,
            clients,
            asked: BTreeMap::new(),
            direct: BTreeMap::new(),
            next_token: 1,
            next_idem: 1,
            told: Vec::new(),
            rejected: Vec::new(),
            answered: Vec::new(),
            got: Vec::new(),
            stale_checks: Vec::new(),
            resumes: Vec::new(),
            copies: Vec::new(),
            memory_acks,
            held: BTreeMap::new(),
            lost: BTreeMap::new(),
            durable_base: BTreeMap::new(),
            lost_base: BTreeMap::new(),
            durable: BTreeSet::new(),
            now: 0,
            counts: ServedCounts::default(),
            notes: Vec::new(),
            digest: 0,
            plant_early_promote_decision: false,
            plant_backup_sink_reads_head: false,
        }
    }

    /// Updates the membership stint tracked for slot `i`.
    pub(crate) fn set_stint(&mut self, i: usize, stint: u64) {
        if let Some(slot) = self.stints.get_mut(i) {
            *slot = stint;
        }
    }

    /// Records a durable snapshot/release `base` for slot `i`'s current stint.
    pub(crate) fn note_base(&mut self, i: usize, base: u64) {
        if base == 0 {
            return;
        }
        let key = (self.node_ids[i], self.stints[i]);
        let slot = self.durable_base.entry(key).or_insert(0);
        *slot = (*slot).max(base);
    }

    pub(crate) fn has_stint(&self, node_id: u16, stint: u64) -> bool {
        let key = (node_id, stint);
        self.held.contains_key(&key)
            || self.lost.contains_key(&key)
            || self.durable_base.contains_key(&key)
            || self.lost_base.contains_key(&key)
    }

    fn mix(&mut self, x: u64) {
        self.digest = (self.digest ^ x).wrapping_mul(0x0000_0100_0000_01b3);
    }

    /// What happened since the last call, folded into one number, for the
    /// digest of the run.
    pub(crate) fn mixed(&mut self) -> u64 {
        std::mem::take(&mut self.digest)
    }

    /// Lines for the transcript.
    pub(crate) fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    /// Makes every member started from now on run engines that release
    /// outcomes as soon as they are decided, so that the checks can be seen
    /// to catch it.
    pub(crate) fn relax(&mut self) {
        self.cfg.durability = Durability::Relaxed;
    }

    /// Updates the [`EngineConfig`] used by members and standbys started from
    /// now on, and by the replay oracle.
    pub(crate) fn tune_engine(&mut self, f: impl FnOnce(&mut EngineConfig)) {
        f(&mut self.cfg);
    }

    pub(crate) fn set_plant_early_promote_decision(&mut self, on: bool) {
        self.plant_early_promote_decision = on;
    }

    pub(crate) fn set_plant_backup_sink_reads_head(&mut self, on: bool) {
        self.plant_backup_sink_reads_head = on;
    }

    /// Attaches views and sinks (`EveryNode` and `LeaderOnly`) to every
    /// running and future replica host in this served group.
    pub(crate) fn attach_followers(
        &mut self,
        followers: Followers<Ledger>,
        roles: &[(Option<u64>, Role)],
        clocks: &[Nanos],
        protocol: &mut History,
    ) {
        let count = followers.slot_count();
        let n = self.hosts.len();
        self.follower_skipped = vec![vec![false; count]; n];
        self.follower_settled = vec![Lsn::ZERO; count];
        for i in 0..n {
            if let Some(host) = self.hosts[i].as_mut() {
                let mut slots = followers.make_slots_mapped(|p| Box::new(ServedProjection(p)));
                let first = host.member.point().first();
                let newest = host.standby.newest();
                let (view_opt, role) = roles[i];
                let is_primary = role == Role::Primary;
                let view = view_opt.unwrap_or(0);
                let now = clocks[i];
                let clock: Arc<dyn Clock> = Arc::new(SimClock::new(now));
                for (k, slot) in slots.iter_mut().enumerate() {
                    let Ok(raw) = (host.open)() else {
                        continue;
                    };
                    let rp = if slot.is_sink() && !slot.is_leader_only() {
                        host.sink_point.clone()
                    } else {
                        host.member.point().clone()
                    };
                    let reader = Box::new(Bounded::new(raw, rp));
                    let dir = self.disks[i].dir(&slot.dir);
                    if let Err(e) = slot.open_with_bounds(
                        &self.app,
                        self.cfg.partition,
                        dir,
                        clock.clone(),
                        reader,
                        first,
                        newest,
                        now,
                        is_primary,
                        view,
                    ) {
                        if first > Lsn(1) && !slot.is_leader_only() {
                            self.follower_skipped[i][k] = true;
                        } else {
                            protocol.broke(
                                ClusterRule::Engine(if slot.is_view() {
                                    Rule::View
                                } else {
                                    Rule::Sink
                                }),
                                format!("replica {i} could not open {}: {e}", slot.name),
                            );
                        }
                    } else if !slot.is_leader_only()
                        && slot.position().is_some_and(|p| p.next() < first)
                    {
                        self.follower_skipped[i][k] = true;
                    }
                }
                host.slots = slots;
            }
        }
        self.followers = Some(followers);
    }

    /// Updates `LeaderOnly` [`SinkLead`](zr_engine::SinkLead) handles on replica `i`.
    pub(crate) fn on_role(&mut self, i: usize, role: Role, view: u64, now: Nanos) {
        if let Some(host) = self.hosts[i].as_mut() {
            for slot in &mut host.slots {
                slot.on_role(role == Role::Primary, view, now);
            }
        }
    }

    fn local_follower_floor(&self, i: usize, first: Lsn) -> Lsn {
        let mut floor = Lsn(u64::MAX);
        let Some(host) = self.hosts[i].as_ref() else {
            return floor;
        };
        for (k, slot) in host.slots.iter().enumerate() {
            if slot.is_leader_only() || slot.is_cut() {
                continue;
            }
            if self
                .follower_skipped
                .get(i)
                .and_then(|v| v.get(k))
                .copied()
                .unwrap_or(false)
            {
                continue;
            }
            if let Some(s) = slot.position()
                && s.next() >= first
            {
                floor = floor.min(s);
            }
        }
        floor
    }

    fn step_followers(
        &mut self,
        i: usize,
        now: Nanos,
        replica: Option<&Replica>,
        steps: usize,
        protocol: &mut History,
    ) {
        let Some(host) = self.hosts[i].as_mut() else {
            return;
        };
        let first = host.member.point().first();
        let newest = host.standby.newest();
        host.sink_point.set_first(first);
        let sink_at = if self.plant_backup_sink_reads_head
            && replica.is_some_and(|r| r.role() != Role::Primary)
        {
            replica.map_or_else(|| host.member.point().get(), Replica::head)
        } else {
            host.member.point().get()
        };
        host.sink_point.set(sink_at);
        let is_primary = replica.is_some_and(|r| r.role() == Role::Primary);
        let view = replica.map_or(0, Replica::view);
        let clock: Arc<dyn Clock> = Arc::new(SimClock::new(now));
        for (k, slot) in host.slots.iter_mut().enumerate() {
            slot.set_now(now);
            slot.set_snapshot(newest);
            let skipped = self
                .follower_skipped
                .get(i)
                .and_then(|v| v.get(k))
                .copied()
                .unwrap_or(false);
            if !slot.is_leader_only()
                && !skipped
                && first > Lsn(1)
                && slot.position().is_some_and(|p| p.next() < first)
            {
                if let Some(flag) = self.follower_skipped.get_mut(i).and_then(|v| v.get_mut(k)) {
                    *flag = true;
                }
                if slot.is_sink() {
                    slot.close();
                    if let Ok(raw) = (host.open)() {
                        let reader = Box::new(Bounded::new(raw, host.sink_point.clone()));
                        let dir = self.disks[i].dir(&slot.dir);
                        let _ = slot.open_with_bounds(
                            &self.app,
                            self.cfg.partition,
                            dir,
                            clock.clone(),
                            reader,
                            first,
                            newest,
                            now,
                            is_primary,
                            view,
                        );
                    }
                }
                continue;
            }
            if skipped && !slot.is_leader_only() {
                continue;
            }
            let before = slot.settled();
            for _ in 0..steps {
                if slot.step().is_some() || !slot.busy {
                    break;
                }
            }
            let after = slot.settled();
            if let Some(s) = self.follower_settled.get_mut(k) {
                *s = (*s).max(after);
            }
            if !slot.is_leader_only()
                && slot.is_sink()
                && after > before
                && let Some(r) = replica
                && after > r.commit()
            {
                protocol.broke(
                    ClusterRule::Engine(Rule::Sink),
                    format!(
                        "replica {i} {} delivered position {after}, past commit {}",
                        slot.name,
                        r.commit()
                    ),
                );
            }
        }
    }

    /// Ticks views and sinks on replica `i` at local clock `now`.
    pub(crate) fn tick(
        &mut self,
        i: usize,
        now: Nanos,
        replica: Option<&Replica>,
        protocol: &mut History,
    ) {
        self.step_followers(i, now, replica, 4, protocol);
    }

    /// Takes the released outcome for a request submitted directly, if ready.
    pub(crate) fn take_direct(&mut self, token: u64) -> Option<Outcome<Ledger>> {
        self.direct.remove(&token).map(|(outcome, _, _)| outcome)
    }

    /// Takes the released outcome, incarnation, and release metadata for a
    /// request submitted directly, if ready.
    pub(crate) fn take_direct_with_release(
        &mut self,
        token: u64,
    ) -> Option<(Outcome<Ledger>, u32, Release)> {
        self.direct.remove(&token)
    }

    /// Snapshots replica `i`'s current standby state as raw snapshot bytes at
    /// `(applied, bytes)` for directed snapshot-ahead discard tests.
    pub(crate) fn standby_snapshot_bytes(&self, i: usize) -> Option<(Lsn, Vec<u8>)> {
        let host = self.hosts.get(i)?.as_ref()?;
        let core = host.standby.core();
        let mut bytes = Vec::new();
        core.snapshot(&mut bytes);
        Some((core.applied(), bytes))
    }

    /// Builds a valid snapshot of `ServedLedger` at `at` with the given
    /// `records` (applied from empty) and saves it into replica `i`'s snapshot
    /// store, returning the raw snapshot bytes.
    pub(crate) fn plant_snapshot_from_records(
        &self,
        i: usize,
        records: &[(Lsn, &[u8])],
    ) -> Result<Lsn, String> {
        let mut core = self.core();
        for &(lsn, raw) in records {
            core.apply_record(lsn, raw).map_err(|e| e.to_string())?;
        }
        let at = core.applied();
        let mut bytes = Vec::new();
        core.snapshot(&mut bytes);
        self.files[i]
            .save_raw(at, &bytes)
            .map_err(|e| e.to_string())?;
        Ok(at)
    }

    /// Returns replica `i`'s standby applied incarnation and closed boundaries,
    /// if running.
    pub(crate) fn standby_incarnations(
        &self,
        i: usize,
    ) -> Option<(u32, Vec<super::IncarnationBoundary>)> {
        let host = self.hosts.get(i)?.as_ref()?;
        let core = host.standby.core();
        Some((core.incarnation(), core.incarnations().to_vec()))
    }

    /// Returns replica `i`'s active engine incarnation and closed boundaries,
    /// if promoted.
    pub(crate) fn engine_incarnations(
        &self,
        i: usize,
    ) -> Option<(u32, Vec<super::IncarnationBoundary>)> {
        let engine = self.hosts.get(i)?.as_ref()?.member.engine()?;
        let core = engine.core();
        Some((core.incarnation(), core.incarnations().to_vec()))
    }

    /// Removes only intact snapshot files on replica `i` that fail
    /// [`Core::check_snapshot_against`] for `chosen_boundaries`, leaving valid
    /// older snapshots intact.
    fn prune_stale_snapshots(&self, i: usize, chosen_boundaries: &[(u32, Lsn, u64)]) -> usize {
        if chosen_boundaries.is_empty() {
            return 0;
        }
        let Ok(intact) = self.files[i].intact() else {
            return 0;
        };
        let mut stale = Vec::new();
        for (snap_at, bytes) in intact {
            if let Ok(core) = Core::restore(
                self.app.clone(),
                self.cfg.partition,
                self.cfg.idem_entries,
                self.cfg.idem_bytes,
                snap_at,
                &bytes,
            ) && core.check_snapshot_against(chosen_boundaries).is_err()
            {
                stale.push(snap_at);
            }
        }
        let count = stale.len();
        self.files[i].remove_lsns(&stale);
        count
    }

    /// Checks whether replica `i`'s standby stands past `chosen_boundaries`
    /// and discards it (pruning only stale snapshot files on disk and reopening
    /// from any surviving valid snapshot) if so, returning whether a discard
    /// occurred.
    pub(crate) fn check_standby_boundary(
        &mut self,
        i: usize,
        chosen_boundaries: &[(u32, Lsn, u64)],
    ) -> bool {
        if chosen_boundaries.is_empty() {
            return false;
        }
        let pruned = self.prune_stale_snapshots(i, chosen_boundaries);
        let Some(host) = self.hosts.get_mut(i).and_then(Option::as_mut) else {
            return pruned > 0;
        };
        if let Some(refusal) = host.standby.discard_if_past_boundary(chosen_boundaries) {
            let (open, point) = (host.open.clone(), host.member.point().clone());
            self.counts.snapshots_discarded += 1;
            if let Ok(rebuilt) = self.standby(i, &open, &point)
                && let Some(host) = self.hosts.get_mut(i).and_then(Option::as_mut)
            {
                host.standby = rebuilt;
            }
            self.notes.push(format!(
                "replica {i}: discarded standby snapshot past boundary: {}",
                refusal.detail
            ));
            return true;
        }
        pruned > 0
    }

    /// How many clients there are.
    pub(crate) fn clients(&self) -> usize {
        self.clients.len()
    }

    /// What the engines did, counted.
    pub(crate) fn counts(&self) -> ServedCounts {
        let mut c = self.counts.clone();
        for host in self.hosts.iter().flatten() {
            let s = host.member.stats();
            c.step_downs += s.step_downs + s.stops;
            c.refused_at_step_down += s.refused_at_step_down;
        }
        c.snapshots = self.files.iter().map(SnapshotFiles::saved).sum();
        c
    }

    fn core(&self) -> Core<ServedLedger> {
        Core::new(
            self.app.clone(),
            self.cfg.partition,
            self.cfg.idem_entries,
            self.cfg.idem_bytes,
        )
        .with_idem_legacy_max_records(self.cfg.effective_idem_legacy_max_records())
    }

    // ----- Replicas going up and down -----

    /// A standby of replica `i` from the newest snapshot on its disk, or
    /// from the start of the log if there is none, reading the log `open`
    /// opens up to `point`.
    fn standby(
        &self,
        i: usize,
        open: &OpenReader,
        point: &ReadPoint,
    ) -> Result<Standby<ServedLedger>, String> {
        let mut store = self.files[i].open().map_err(|e| e.to_string())?;
        let mut core = match store.latest().map_err(|e| e.to_string())? {
            Some((lsn, bytes)) => Core::restore(
                self.app.clone(),
                self.cfg.partition,
                self.cfg.idem_entries,
                self.cfg.idem_bytes,
                lsn,
                &bytes,
            )
            .map_err(|e| e.to_string())?,
            None => self.core(),
        };
        core.set_idem_legacy_max_records(self.cfg.effective_idem_legacy_max_records());
        let reader = (open)().map_err(|e| e.to_string())?;
        let reader = Box::new(Bounded::new(reader, point.clone()));
        Ok(Standby::new(core, reader, store, self.every))
    }

    /// Replica `i` started: a member with no engine, and a standby from the
    /// newest valid snapshot on its disk, each reading the log through `open`,
    /// which its store gave.
    pub(crate) fn started(
        &mut self,
        i: usize,
        open: OpenReader,
        replica: &mut Replica,
        chosen_boundaries: &[(u32, Lsn, u64)],
        now: Nanos,
        protocol: &mut History,
    ) {
        let point = ReadPoint::new();
        let first = replica.base().next();
        point.set_first(first);
        let sink_point = ReadPoint::new();
        sink_point.set_first(first);
        let sink_init = if self.plant_backup_sink_reads_head && replica.role() != Role::Primary {
            replica.head()
        } else {
            replica.readable()
        };
        sink_point.set(sink_init);
        match self.standby(i, &open, &point) {
            Ok(mut standby) => {
                if !chosen_boundaries.is_empty() {
                    let _ = self.prune_stale_snapshots(i, chosen_boundaries);
                    if let Some(refusal) = standby.discard_if_past_boundary(chosen_boundaries) {
                        self.counts.snapshots_discarded += 1;
                        self.notes.push(format!(
                            "replica {i}: discarded standby snapshot past boundary on start: {}",
                            refusal.detail
                        ));
                        if let Ok(rebuilt) = self.standby(i, &open, &point) {
                            standby = rebuilt;
                        }
                    }
                }
                if standby.core().applied() > Lsn::ZERO {
                    replica.note_time(
                        standby.core().applied(),
                        standby.core().at(),
                        standby.core().incarnations(),
                    );
                }
                let newest = standby.newest();
                let mut slots = self
                    .followers
                    .as_ref()
                    .map(|f| f.make_slots_mapped(|p| Box::new(ServedProjection(p))))
                    .unwrap_or_default();
                let is_primary = replica.role() == Role::Primary;
                let view = replica.view();
                let clock: Arc<dyn Clock> = Arc::new(SimClock::new(now));
                for (k, slot) in slots.iter_mut().enumerate() {
                    let Ok(raw) = open() else {
                        continue;
                    };
                    let rp = if slot.is_sink() && !slot.is_leader_only() {
                        sink_point.clone()
                    } else {
                        point.clone()
                    };
                    let reader = Box::new(Bounded::new(raw, rp));
                    let dir = self.disks[i].dir(&slot.dir);
                    if let Err(e) = slot.open_with_bounds(
                        &self.app,
                        self.cfg.partition,
                        dir,
                        clock.clone(),
                        reader,
                        first,
                        newest,
                        now,
                        is_primary,
                        view,
                    ) {
                        if first > Lsn(1) && !slot.is_leader_only() {
                            if let Some(flag) =
                                self.follower_skipped.get_mut(i).and_then(|v| v.get_mut(k))
                            {
                                *flag = true;
                            }
                        } else {
                            protocol.broke(
                                ClusterRule::Engine(if slot.is_view() {
                                    Rule::View
                                } else {
                                    Rule::Sink
                                }),
                                format!("replica {i} could not open {}: {e}", slot.name),
                            );
                        }
                    } else if !slot.is_leader_only()
                        && first > Lsn(1)
                        && slot.position().is_some_and(|p| p.next() < first)
                        && let Some(flag) =
                            self.follower_skipped.get_mut(i).and_then(|v| v.get_mut(k))
                    {
                        *flag = true;
                    }
                }
                let member = Member::new(self.cfg.clone(), point, open.clone());
                self.hosts[i] = Some(Host {
                    member,
                    standby,
                    open,
                    sink_point,
                    slots,
                    catch_up: None,
                    installed_seen: replica.counters().installed,
                });
            }
            Err(e) => protocol.broke(
                ClusterRule::Engine(Rule::Fallback),
                format!("replica {i} could not start its standby from its snapshots: {e}"),
            ),
        }
    }

    /// Replica `i`'s disk was lost: its store holds nothing any more.
    /// What it made durable before still counts towards what was made
    /// durable on f + 1 replicas, as damage does not undo it (D345):
    /// losing a disk is one of the f failures the group bears, and the
    /// replica comes back only through its peers (D311, D375).
    pub(crate) fn lost_disk(&mut self, i: usize) {
        let key = (self.node_ids[i], self.stints[i]);
        if let Some(held) = self.held.remove(&key) {
            self.lost.entry(key).or_default().extend(held);
        }
        if let Some(base) = self.durable_base.remove(&key) {
            let slot = self.lost_base.entry(key).or_insert(0);
            *slot = (*slot).max(base);
        }
    }

    /// Whether replica `i`'s standby is absent or has already reached `base`.
    pub(crate) fn standby_ready(&self, i: usize, base: Lsn) -> bool {
        self.hosts[i]
            .as_ref()
            .is_none_or(|h| h.standby.core().applied() >= base)
    }

    /// Has replica `i`'s log released behind its standby's snapshots, at
    /// the replica's time `now`: the replica learns of the standby's newest
    /// snapshot, which it can send a peer, and releases what the standby's
    /// snapshot before it no longer needs.
    pub(crate) fn keep(
        &mut self,
        i: usize,
        now: Nanos,
        replica: &mut Replica,
        out: &mut Vec<Output>,
    ) {
        let floor = self.local_follower_floor(i, replica.base().next());
        let Some(host) = self.hosts[i].as_mut() else {
            return;
        };
        if host.standby.core().applied() < replica.base() {
            return;
        }
        let _ = host.standby.release(floor);
        replica.snapshot_saved(host.standby.newest());
        replica.set_local_replay_floor(host.standby.replay_floor().max(replica.base()));
        let wanted = host.member.point().release_wanted();
        replica.release(now, Lsn(wanted.0.saturating_sub(1)), out);
    }

    /// Replica `i` went down: what its clients waited for has an unknown
    /// outcome, and its subscriptions are gone.
    pub(crate) fn down(&mut self, i: usize) {
        let Some(mut host) = self.hosts[i].take() else {
            return;
        };
        for slot in &mut host.slots {
            slot.close();
        }
        let s = host.member.stats();
        self.counts.step_downs += s.step_downs + s.stops;
        self.counts.refused_at_step_down += s.refused_at_step_down;
        let gone: Vec<u64> = self
            .asked
            .iter()
            .filter(|(_, a)| a.node == i)
            .map(|(&token, _)| token)
            .collect();
        let n = self.hosts.len() as u64;
        for token in gone {
            let Some(a) = self.asked.remove(&token) else {
                continue;
            };
            let Some(c) = a.client else {
                continue;
            };
            let target = self.rng.below(n) as usize;
            let client = &mut self.clients[c];
            let current = client.waits_on(token);
            if current {
                client.open = None;
                client.target = target;
            }
            match a.what {
                What::Command {
                    key,
                    idem: Some(idem),
                    command,
                    promise,
                    ..
                } if current => {
                    client.again = Some(Again {
                        key,
                        idem,
                        command,
                        promise,
                    })
                }
                What::Subscribe { .. } if a.live => {
                    client.subscribed = None;
                    client.resume = client.last.is_some();
                    client.ended_at = Some(i);
                    client.target = target;
                }
                _ => {}
            }
        }
    }

    // ----- After every call into a replica -----

    /// Brings replica `i`'s member, standby and catch-ups in line with the
    /// replica, after any call into it and before `out` is carried out, and
    /// looks at everything that came out. `now` is the replica's clock and
    /// `t` the group's. Returns the batches the engine handed the replica:
    /// the first position, the number of records and their CRC-32C.
    #[allow(
        clippy::too_many_arguments,
        reason = "replica state, clocks, outputs, boundaries, and protocol history"
    )]
    pub(crate) fn after(
        &mut self,
        i: usize,
        now: Nanos,
        t: Nanos,
        replica: &mut Replica,
        out: &mut Vec<Output>,
        chosen_boundaries: &[(u32, Lsn, u64)],
        protocol: &mut History,
    ) -> Vec<(Lsn, u32, u32)> {
        self.now = t;
        let mut written = Vec::new();
        let Some(host) = self.hosts[i].as_mut() else {
            return written;
        };
        host.member.set_time(Timestamp(now));
        let had = host.member.engine().is_some();
        let ends = |h: &Host| h.member.stats().step_downs + h.member.stats().stops;
        let ended = ends(host);
        host.member.after(replica, out, &mut |first, records| {
            let mut count = 0u32;
            let mut digest = 0u32;
            for record in records.iter() {
                count += 1;
                digest = crc32c_append(digest, record);
            }
            written.push((first, count, digest));
        });
        let stepped = ends(host) > ended;
        if host.member.engine().is_none() {
            host.catch_up = None;
        }
        let _ = self.check_standby_boundary(i, chosen_boundaries);
        let Some(host) = self.hosts[i].as_mut() else {
            return written;
        };
        let applied = host.standby.core().applied();
        let newest = host.standby.newest();
        let installed = replica.counters().installed;
        let need = replica.base().max(replica.snapshot_needed_at());
        let mut wait_snapshot = replica.needs_snapshot() && applied < need;
        if !wait_snapshot
            && (applied < replica.base()
                || installed > host.installed_seen
                || replica.snapshot() > applied
                || replica.snapshot() > newest)
        {
            // A snapshot from a peer was installed, or local snapshots were
            // damaged behind `replica.base()` (D376). Re-open local snapshots
            // unless a peer repair is already in flight; if still behind, ask a
            // peer for a replacement snapshot.
            if !replica.needs_snapshot() {
                let (open, point) = (host.open.clone(), host.member.point().clone());
                match self.standby(i, &open, &point) {
                    Ok(standby) if standby.core().applied() >= replica.base() => {
                        let at = standby.core().applied();
                        replica.note_time(at, standby.core().at(), standby.core().incarnations());
                        let f = standby.core().read_only_fence();
                        replica.restore_read_only_fence(f.current_epoch(), f.is_fenced(), out);
                        if let Some(host) = self.hosts[i].as_mut() {
                            host.standby = standby;
                            host.installed_seen = installed;
                        }
                        self.counts.restored += 1;
                        self.notes
                            .push(format!("replica {i}: its standby starts again at {at}"));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        protocol.broke(
                            ClusterRule::Engine(Rule::Fallback),
                            format!("replica {i} could not start its standby again: {e}"),
                        );
                        wait_snapshot = true;
                    }
                }
            }
            if !wait_snapshot
                && self.hosts[i]
                    .as_ref()
                    .is_some_and(|h| h.standby.core().applied() < replica.base())
            {
                if replica.need_snapshot(now, out)
                    || replica.role() == Role::Stopped
                    || replica.member_role() == MemberRole::Retired
                    || replica.is_idle()
                {
                    wait_snapshot = true;
                } else {
                    let at = self.hosts[i]
                        .as_ref()
                        .map_or(Lsn::ZERO, |h| h.standby.core().applied());
                    protocol.broke(
                        ClusterRule::Engine(Rule::Fallback),
                        format!(
                            "replica {i}'s log starts after {}, and its newest snapshot is at {at}",
                            replica.base(),
                        ),
                    );
                    wait_snapshot = true;
                }
            }
        }
        if !wait_snapshot {
            let floor = self.local_follower_floor(i, replica.base().next());
            let Some(host) = self.hosts[i].as_mut() else {
                return written;
            };
            let prev_newest = host.standby.newest();
            let mut failed = None;
            for _ in 0..4 {
                match host.standby.step() {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        failed = Some(e.to_string());
                        break;
                    }
                }
            }
            if host.standby.newest() > prev_newest {
                replica.note_time(
                    host.standby.newest(),
                    host.standby.core().at(),
                    host.standby.core().incarnations(),
                );
            }
            if failed.is_none()
                && let Err(e) = host.standby.release(floor)
            {
                failed = Some(e.to_string());
            }
            if let Some(e) = failed {
                protocol.broke(
                    ClusterRule::Engine(Rule::Diverged),
                    format!("the standby of replica {i} could not apply the committed log: {e}"),
                );
            }
            if let Some(head) = host.member.wants_core(replica) {
                self.promote(i, head, replica);
            }
        }
        self.step_followers(i, now, Some(replica), 4, protocol);
        let quiet = !had
            && self.hosts[i]
                .as_ref()
                .is_some_and(|h| h.member.engine().is_none());
        self.drain(i, replica, protocol, quiet);
        self.catch_ups(i, replica, protocol);
        if stepped {
            self.stepped_down(i, protocol);
        }
        written
    }

    /// Builds the engine of replica `i`, the primary, at `head`, from a
    /// snapshot only if the log still holds what follows it.
    fn promote(&mut self, i: usize, head: Lsn, replica: &Replica) {
        let base = replica.base();
        let snapshot = if self.rng.chance(1, 3) {
            self.files[i].intact().ok().and_then(|all| {
                all.into_iter()
                    .rev()
                    .find(|(lsn, _)| *lsn <= head && *lsn >= base)
            })
        } else {
            None
        };
        let fresh = self.core();
        let app = self.app.clone();
        let cfg = self.cfg.clone();
        let Some(host) = self.hosts[i].as_mut() else {
            return;
        };
        for _ in 0..64 {
            if host.standby.core().applied() >= head || !matches!(host.standby.step(), Ok(true)) {
                break;
            }
        }
        if host.standby.core().applied() != head {
            return;
        }
        let used = snapshot.as_ref().map(|(lsn, _)| *lsn);
        let core = match snapshot {
            Some((lsn, bytes)) => Core::restore(
                app,
                cfg.partition,
                cfg.idem_entries,
                cfg.idem_bytes,
                lsn,
                &bytes,
            ),
            None => host
                .standby
                .core()
                .duplicate()
                .map(|copy| copy.unwrap_or(fresh)),
        };
        let promoted = core.and_then(|core| host.member.promote(replica, core, ()));
        match promoted {
            Ok(true) => {
                let mut bytes = Vec::new();
                if let Some(engine) = host.member.engine() {
                    engine.core().snapshot(&mut bytes);
                }
                let readers = (host.open)()
                    .map(|r| {
                        vec![Box::new(Bounded::new(r, host.member.point().clone()))
                            as Box<dyn LogReader>]
                    })
                    .unwrap_or_default();
                host.catch_up = Some(CatchUpFollower::new(readers));
                self.counts.promotions += 1;
                self.counts.from_snapshot += u64::from(used.is_some());
                let how = used.map_or("a copy of its standby".to_string(), |lsn| {
                    format!("its snapshot at {lsn} and the log after it")
                });
                let view = replica.view();
                self.notes.push(format!(
                    "replica {i}: engine built at {head} in view {view} from {how}"
                ));
                self.copies.push(Copy {
                    at: head,
                    bytes,
                    rule: Rule::Fallback,
                    what: format!("the engine replica {i} built in view {view} from {how}"),
                });
                self.mix(0xe1 ^ (head.0 << 8) ^ i as u64);
            }
            Ok(false) => {}
            Err(e) => self.notes.push(format!(
                "replica {i}: the engine could not be built yet: {e}"
            )),
        }
    }

    /// Hands replica `i`'s engine's catch-ups to its follower, runs it, and
    /// reports back what ended.
    fn catch_ups(&mut self, i: usize, replica: &Replica, protocol: &mut History) {
        let app = self.app.clone();
        let Some(host) = self.hosts[i].as_mut() else {
            return;
        };
        let (Some(engine), Some(follower)) = (host.member.engine_mut(), host.catch_up.as_mut())
        else {
            return;
        };
        while let Some(part) = engine.take_catch_up() {
            follower.add(part);
        }
        let mut got = Vec::new();
        for _ in 0..4 {
            let worked = follower.step(&*app, &mut |token, key, place, body| {
                got.push((*token, key.clone(), place, body.clone()));
                Delivery::Taken
            });
            if !worked {
                break;
            }
        }
        // A part that met damage in the log ends its subscription with the
        // damage and its position, which the history checks as it checks any
        // end; the simulator keeps no health, so the error's text is not
        // taken.
        while let Some((id, through, how)) = follower.take_done() {
            engine.caught_up(id, through, how);
        }
        let inc = engine.incarnation();
        let release = Release {
            promise: Promise::Durable,
            durable_through: engine.durable(),
        };
        for (token, key, place, body) in got {
            self.counts.caught_up += 1;
            self.item(i, token, key, place, body, inc, release, replica, protocol);
        }
        self.drain(i, replica, protocol, false);
    }

    /// Looks at everything replica `i`'s member releases. `quiet` says that
    /// it had no engine before this call and has none now.
    fn drain(&mut self, i: usize, replica: &Replica, protocol: &mut History, quiet: bool) {
        loop {
            let Some((token, outcome, incarnation, release)) = self.hosts[i]
                .as_mut()
                .and_then(|host| host.member.next_released())
            else {
                return;
            };
            self.mix(token ^ ((name(&outcome).len() as u64) << 32));
            if quiet && outcome.refusal().is_none() {
                protocol.broke(
                    ClusterRule::Engine(Rule::Stopped),
                    format!(
                        "replica {i}, with no engine, released {} for request {token}",
                        name(&outcome)
                    ),
                );
            }
            match outcome {
                Outcome::Push { key, place, body } => self.item(
                    i,
                    token,
                    key,
                    place,
                    body,
                    incarnation,
                    release,
                    replica,
                    protocol,
                ),
                outcome => {
                    self.released(i, token, outcome, incarnation, release, replica, protocol)
                }
            }
        }
    }

    /// Replica `i`'s store made a batch durable, or stopped holding some.
    pub(crate) fn held(&mut self, i: usize, h: Held) {
        let key = (self.node_ids[i], self.stints[i]);
        let held = self.held.entry(key).or_default();
        match h {
            Held::Durable { first, hash } => {
                held.insert(first, hash);
            }
            Held::Writing { first, hash } => {
                if held.get(&first) != Some(&hash) {
                    held.remove(&first);
                }
            }
            Held::Above { after } => {
                held.split_off(&(after + 1));
            }
            Held::Between { first, last } => {
                held.retain(|at, _| !(first..=last).contains(at));
            }
            // Released behind a durable snapshot, what the batches held
            // is still durable on the replica.
            Held::Below { .. } => {}
        }
    }

    /// Why position `p`, which an outcome of `replica` rests on, is not in
    /// a batch durable on `n / 2 + 1` members of the active epoch's list (by
    /// exact `(node, stint)`), if it is not. The stores are the ground truth:
    /// a batch is durable on a replica once its store has synced it, its
    /// persist record and its name, until the store writes another over it or
    /// removes it. Damage done since does not undo that it was made durable
    /// (D345), nor does losing the disk (D375).
    fn early(&mut self, replica: &Replica, p: Lsn) -> Option<String> {
        let base = replica.base();
        if p <= base || (p == base.next() && p > replica.head()) {
            // Released behind a durable snapshot after the group committed
            // it, or the first position of a log that holds nothing after
            // its snapshot yet, which a subscription that lagged is told
            // of: nothing it rests on is the replica's to lose (D375).
            return None;
        }
        let Some(b) = replica.batch_holding(p) else {
            return Some(format!("its replica holds no batch at {p}"));
        };
        let epoch = replica.epoch();
        let members = replica.member_list();
        let need = zr_cluster::quorum(members.len());
        if let Some(hash) = b.hash
            && self.durable.contains(&(epoch, b.first.0, hash))
        {
            return None;
        }
        // The chain hashes held at its first position across members of the
        // list in force, counted strictly by `(node, stint)`, plus members
        // whose durable snapshot base already covers `p`.
        let mut holders: BTreeMap<u64, usize> = BTreeMap::new();
        let mut base_holders: usize = 0;
        for m in members.iter() {
            let key = (m.node, m.stint);
            let covered_by_base = self.durable_base.get(&key).is_some_and(|&at| at >= p.0)
                || self.lost_base.get(&key).is_some_and(|&at| at >= p.0);
            if covered_by_base {
                base_holders += 1;
                continue;
            }
            let now = self.held.get(&key).and_then(|h| h.get(&b.first.0).copied());
            let before = self
                .lost
                .get(&key)
                .into_iter()
                .flat_map(|l| l.range((b.first.0, 0)..=(b.first.0, u64::MAX)))
                .map(|&(_, hash)| hash);
            let hashes: BTreeSet<u64> = now.into_iter().chain(before).collect();
            for hash in hashes {
                *holders.entry(hash).or_default() += 1;
            }
        }
        // A replica that does not know the chain hash of its batch, as after
        // a start that did not trust its superblock, is held to the batch
        // most members hold.
        let (hash, count) = match b.hash {
            Some(hash) => (
                hash,
                holders.get(&hash).copied().unwrap_or(0) + base_holders,
            ),
            None => holders
                .iter()
                .max_by_key(|(_, count)| **count)
                .map_or((0, base_holders), |(&hash, &count)| {
                    (hash, count + base_holders)
                }),
        };
        if count >= need {
            if b.hash.is_some() || hash != 0 {
                self.durable.insert((epoch, b.first.0, hash));
            }
            return None;
        }
        Some(format!(
            "the batch at {} is durable on {count} member(s) of epoch {epoch}, of the {need} it must be",
            b.first
        ))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "an outcome, where it came from and the history it goes to"
    )]
    fn check_early(
        &mut self,
        i: usize,
        token: u64,
        what: &str,
        p: Lsn,
        replica: &Replica,
        protocol: &mut History,
    ) {
        if p > Lsn::ZERO
            && let Some(why) = self.early(replica, p)
        {
            protocol.broke(
                ClusterRule::Engine(Rule::Early),
                format!("replica {i} released {what} for request {token} at position {p}: {why}"),
            );
        }
    }

    /// An item for subscription `token`, from the engine or a catch-up.
    #[allow(
        clippy::too_many_arguments,
        reason = "an item, release metadata, where it came from and the history it goes to"
    )]
    fn item(
        &mut self,
        i: usize,
        token: u64,
        key: Bytes,
        place: Place,
        body: Bytes,
        incarnation: u32,
        release: Release,
        replica: &Replica,
        protocol: &mut History,
    ) {
        let position = place.lsn();
        let req_promise = self
            .asked
            .get(&token)
            .map_or(Promise::Durable, |a| a.what.requested_promise());
        self.check_release_promise(
            i,
            token,
            "an item",
            Some(position),
            false,
            incarnation,
            req_promise,
            release,
            replica,
            protocol,
        );
        self.counts.items += 1;
        let Some(c) = self
            .asked
            .get(&token)
            .filter(|a| a.live && a.node == i)
            .and_then(|a| a.client)
        else {
            return protocol.broke(
                ClusterRule::Engine(Rule::Answers),
                format!(
                    "replica {i} sent an item at {place:?} for {token}, which is no subscription in place there"
                ),
            );
        };
        let client = &mut self.clients[c];
        let same_or_older_inc = client
            .last_incarnation
            .is_none_or(|prev_inc| incarnation <= prev_inc);
        if same_or_older_inc
            && let Some(last) = client.last
            && place <= last
        {
            protocol.broke(
                ClusterRule::Engine(Rule::Answers),
                format!(
                    "subscription {token} got an item at {place:?} after one at {last:?}, from replica {i}"
                ),
            );
        }
        client.last = Some(place);
        client.last_incarnation = Some(incarnation);
        client.last_body = Some(body.clone());
        if let Some(idx) = client.active_resume.take() {
            self.resumes[idx].first_push = Some((place, body.clone()));
        }
        client.follow.push(place);
        self.got.push(Got {
            client: c,
            token,
            key,
            place,
            body,
            incarnation,
            promise: release.promise,
        });
    }

    /// Checks [`ClusterRule::DefaultUntouched`] (`M2`),
    /// [`ClusterRule::NothingPastDurable`] (`M13`), and [`Rule::Early`] on a
    /// released outcome.
    #[allow(
        clippy::too_many_arguments,
        reason = "outcome classification, promise, release metadata, replica, and history"
    )]
    fn check_release_promise(
        &mut self,
        i: usize,
        token: u64,
        what: &str,
        pos: Option<Lsn>,
        is_lagged: bool,
        incarnation: u32,
        req_promise: Promise,
        release: Release,
        replica: &Replica,
        protocol: &mut History,
    ) {
        if req_promise == Promise::Durable && release.promise == Promise::Replicated {
            protocol.broke(
                ClusterRule::NothingPastDurable,
                format!(
                    "replica {i} released {what} for default Durable request {token} with Replicated promise"
                ),
            );
            protocol.broke(
                ClusterRule::DefaultUntouched,
                format!(
                    "replica {i} answered Durable request {token} ({what}) from replicated memory"
                ),
            );
        }
        let Some(p) = pos else {
            return;
        };
        if p == Lsn::ZERO {
            return;
        }
        let base = replica.base();
        let lag_floor = is_lagged && p == base.next();
        if release.promise == Promise::Durable {
            if !lag_floor && p > base && (p > release.durable_through || p > replica.commit()) {
                protocol.broke(
                    ClusterRule::NothingPastDurable,
                    format!(
                        "replica {i} released Durable {what} for request {token} at {p} past durable_through {} / commit {}",
                        release.durable_through,
                        replica.commit()
                    ),
                );
            }
            if !lag_floor {
                self.check_early(i, token, what, p, replica, protocol);
            }
        } else if !lag_floor
            && incarnation == replica.incarnation()
            && p > base
            && p > replica.commit_mem()
        {
            protocol.broke(
                ClusterRule::Engine(Rule::Early),
                format!(
                    "replica {i} released Replicated {what} for request {token} at {p} past commit_mem {}",
                    replica.commit_mem()
                ),
            );
        }
    }

    /// Where client `c` asks next after refusal `r`: at the primary the
    /// refusal names, after the time it says to wait, or at any replica.
    fn refused(&mut self, c: usize, r: &Refusal) {
        let n = self.hosts.len();
        let random = self.rng.below(n as u64) as usize;
        let client = &mut self.clients[c];
        match r.code {
            RefusalCode::NotLeader => {
                client.target = r
                    .leader
                    .and_then(|id| self.slot_of.get(&id).copied())
                    .filter(|&j| j < n)
                    .unwrap_or(random);
            }
            RefusalCode::Overloaded => {
                client.wait = self.now + u64::from(r.retry_after_ms.max(1)) * MS;
            }
            RefusalCode::PositionLost => {
                client.follow = Follow::new();
                client.last = None;
                client.last_incarnation = None;
                client.last_body = None;
                client.resume = false;
                client.active_resume = None;
            }
            _ => client.target = random,
        }
    }

    /// An answer, or the end of a subscription.
    #[allow(
        clippy::too_many_arguments,
        reason = "released outcome, incarnation, release metadata, replica, and history"
    )]
    fn released(
        &mut self,
        i: usize,
        token: u64,
        outcome: Outcome<ServedLedger>,
        incarnation: u32,
        release: Release,
        replica: &Replica,
        protocol: &mut History,
    ) {
        let Some(mut a) = self.asked.remove(&token) else {
            return protocol.broke(
                ClusterRule::Engine(Rule::Answers),
                format!(
                    "replica {i} released {} for {token}, which it holds no request for",
                    name(&outcome)
                ),
            );
        };
        let req_promise = if matches!(outcome, Outcome::Rejected(_) | Outcome::Refused(_)) {
            Promise::Durable
        } else {
            a.what.requested_promise()
        };
        self.check_release_promise(
            i,
            token,
            name(&outcome),
            position(&outcome),
            matches!(outcome, Outcome::Lagged { .. }),
            incarnation,
            req_promise,
            release,
            replica,
            protocol,
        );
        if let Some((req_inc, req_lsn)) = a.what.explicit_position() {
            let (answered, refusal_code, refusal_incarnation, refusal_boundary) = match &outcome {
                Outcome::Refused(r) => (false, Some(r.code), r.incarnation, r.boundary),
                Outcome::Answer { .. } | Outcome::Subscribed { .. } | Outcome::Durable { .. } => {
                    (true, None, None, None)
                }
                _ => (false, None, None, None),
            };
            self.stale_checks.push(StalePositionCheck {
                token,
                req_incarnation: req_inc,
                req_lsn,
                engine_incarnation: incarnation,
                answered,
                refusal_code,
                refusal_incarnation,
                refusal_boundary,
            });
        }
        if a.node != i {
            protocol.broke(
                ClusterRule::Engine(Rule::Answers),
                format!(
                    "replica {i} released {} for {token}, which went to replica {}",
                    name(&outcome),
                    a.node
                ),
            );
        }
        let c = a.client;
        if !outcome.is_answer() {
            // Lagged or Ended: the subscription is over.
            if !a.live {
                return protocol.broke(
                    ClusterRule::Engine(Rule::Answers),
                    format!(
                        "replica {i} ended {token} with {}, which is no subscription in place",
                        name(&outcome)
                    ),
                );
            }
            if let Some(c) = c {
                if let Outcome::Ended { refusal, .. } = &outcome {
                    self.refused(c, refusal);
                }
                let client = &mut self.clients[c];
                client.subscribed = None;
                client.resume = match &outcome {
                    Outcome::Lagged { position, .. } => match client.follow.lagged(*position) {
                        Next::ResumeAfter(_) => true,
                        Next::ReadState(_) => {
                            if let Some(idx) = client.active_resume.take() {
                                self.resumes[idx].read_state = true;
                            }
                            client.follow = Follow::new();
                            client.last_incarnation = None;
                            client.last_body = None;
                            false
                        }
                    },
                    _ => {
                        client.active_resume = None;
                        client.follow.mark().is_some()
                    }
                };
                client.ended_at = Some(i);
            }
            return;
        }
        if a.live {
            return protocol.broke(
                ClusterRule::Engine(Rule::Answers),
                format!(
                    "subscription {token} was answered {} once in place",
                    name(&outcome)
                ),
            );
        }
        // A request the client gave up waiting on is answered all the same,
        // and the client has moved on.
        let current = c.is_some_and(|c| self.clients[c].waits_on(token));
        if let Some(c) = c
            && current
        {
            self.clients[c].open = None;
        }
        let seq = protocol.next();
        match (&a.what, &outcome) {
            (
                What::Command {
                    key,
                    principal,
                    tenant,
                    idem,
                    command,
                    ..
                },
                Outcome::Accepted {
                    position,
                    reply,
                    duplicate,
                },
            ) => {
                let codec_ctx = CodecCtx::new(position.partition, key, *position);
                let mut stored = Vec::new();
                self.app.encode_reply(reply, &codec_ctx, &mut stored);
                self.counts.accepted += 1;
                if release.promise == Promise::Replicated {
                    self.counts.replicated_accepted += 1;
                }
                self.counts.duplicates += u64::from(*duplicate);
                if let Some(c) = c {
                    let client = &mut self.clients[c];
                    if current || client.again.as_ref().map(|g| g.idem) == *idem {
                        client.again = None;
                    }
                }
                let scope = if idem.is_some() {
                    encode_scope(tenant, principal)
                } else {
                    Vec::new()
                };
                let mut reported_balance = *reply;
                if self.plant_early_promote_decision
                    && self.counts.promotions >= 2
                    && let Command::Deposit(amount) = command
                    && reply.0 > *amount
                {
                    // Simulate a promoted primary deciding from balance 0
                    // before catch-up finished.
                    self.plant_early_promote_decision = false;
                    reported_balance = Balance(*amount);
                }
                self.told.push(Told {
                    token,
                    key: key.clone(),
                    idem: *idem,
                    command: command.clone(),
                    scope,
                    owns: idem.is_some() || *command != Command::Touch,
                    position: position.lsn,
                    balance: reported_balance,
                    reply: stored,
                    duplicate: *duplicate,
                    answered: seq,
                    incarnation,
                    promise: release.promise,
                });
            }
            (
                What::Command {
                    key, idem, command, ..
                },
                Outcome::Rejected(rejection),
            ) => {
                self.counts.rejected += 1;
                self.rejected.push(RejectedCmd {
                    token,
                    key: key.clone(),
                    command: command.clone(),
                    rejection: rejection.clone(),
                    invoked: a.invoked,
                    commit_at_answer: replica.commit(),
                    incarnation,
                    promise: release.promise,
                });
                if let Some(c) = c {
                    let client = &mut self.clients[c];
                    if current || client.again.as_ref().map(|g| g.idem) == *idem {
                        client.again = None;
                    }
                }
            }
            (
                What::Command {
                    key,
                    idem,
                    command,
                    promise,
                    ..
                },
                Outcome::Refused(r),
            ) => {
                self.counts.refused += 1;
                if let Some(c) = c
                    && current
                {
                    self.clients[c].again = match (idem, r.code) {
                        (
                            Some(idem),
                            RefusalCode::NotLeader | RefusalCode::Overloaded | RefusalCode::Stopped,
                        ) => Some(Again {
                            key: key.clone(),
                            idem: *idem,
                            command: command.clone(),
                            promise: *promise,
                        }),
                        _ => None,
                    };
                    self.refused(c, r);
                }
            }
            (What::Query { key, query, .. }, Outcome::Answer { position, answer }) => {
                self.counts.answers += 1;
                self.answered.push(Answered {
                    token,
                    key: key.clone(),
                    query: *query,
                    position: position.lsn,
                    answer: *answer,
                    invoked: a.invoked,
                    incarnation,
                    promise: release.promise,
                });
            }
            (What::Subscribe { key, after, .. }, Outcome::Subscribed { mark }) => {
                let resumed = after.is_some();
                if let Some(c) = c {
                    let client = &mut self.clients[c];
                    client.follow.subscribed(*mark);
                    if !resumed {
                        client.first = Some(mark.lsn());
                        client.last = Some(mark.place);
                        client.last_incarnation = Some(incarnation);
                        client.last_body = None;
                        client.active_resume = None;
                    } else {
                        if client.ended_at != Some(i) {
                            self.counts.resumed += 1;
                        }
                        let last_body = if client.last == Some(mark.place)
                            && client.last_incarnation == Some(incarnation)
                        {
                            client.last_body.clone()
                        } else {
                            None
                        };
                        client.last_incarnation = Some(incarnation);
                        let idx = self.resumes.len();
                        self.resumes.push(ResumedCheck {
                            token,
                            key: key.clone(),
                            asked: mark.place,
                            last_body,
                            first_push: None,
                            read_state: false,
                        });
                        client.active_resume = Some(idx);
                    }
                    client.subscribed = Some(token);
                    client.resume = false;
                }
                a.live = true;
                self.asked.insert(token, a);
                return;
            }
            (What::WaitDurable { .. }, Outcome::Durable { .. })
            | (What::Boundaries { .. }, Outcome::Boundaries(_)) => {}
            (
                What::Query { .. }
                | What::Subscribe { .. }
                | What::WaitDurable { .. }
                | What::Boundaries { .. },
                Outcome::Refused(r),
            ) => {
                self.counts.refused += 1;
                if let Some(c) = c
                    && current
                {
                    self.refused(c, r);
                }
            }
            (_, outcome) => protocol.broke(
                ClusterRule::Engine(Rule::Answers),
                format!("request {token} was answered {}", name(outcome)),
            ),
        }
        if c.is_none() {
            self.direct
                .insert(token, (ledger_outcome(outcome), incarnation, release));
        }
    }

    /// Replica `i`'s engine stepped down or stopped: nothing it held may
    /// be left waiting.
    fn stepped_down(&mut self, i: usize, protocol: &mut History) {
        for (token, a) in &self.asked {
            if a.node == i {
                let how = if a.live {
                    "still subscribed"
                } else {
                    "waiting"
                };
                protocol.broke(
                    ClusterRule::Engine(Rule::Stopped),
                    format!(
                        "request {token} was left {how} when the engine of replica {i} stopped"
                    ),
                );
            }
        }
    }

    // ----- Clients -----

    /// What client `c` asks now, and of which replica: nothing while it
    /// waits on an answer, unless it has waited too long, or while it has
    /// been told to wait. `reached` says which replicas can be reached and
    /// `t` is the group's time.
    pub(crate) fn next_ask(
        &mut self,
        c: usize,
        plan: &ClusterPlan,
        reached: &[bool],
        t: Nanos,
    ) -> Option<(usize, What)> {
        let n = self.hosts.len() as u64;
        if let Some((token, since)) = self.clients[c].open {
            let subscribing = self
                .asked
                .get(&token)
                .is_some_and(|a| matches!(a.what, What::Subscribe { .. }));
            if subscribing || t < since + PATIENCE {
                return None;
            }
            // It gives up waiting, and asks again elsewhere.
            let target = self.rng.below(n) as usize;
            let again = match self.asked.get(&token).map(|a| &a.what) {
                Some(What::Command {
                    key,
                    idem: Some(idem),
                    command,
                    promise,
                    ..
                }) => Some(Again {
                    key: key.clone(),
                    idem: *idem,
                    command: command.clone(),
                    promise: *promise,
                }),
                _ => None,
            };
            let client = &mut self.clients[c];
            client.open = None;
            client.target = target;
            if again.is_some() {
                client.again = again;
            }
        }
        let client = &self.clients[c];
        if t < client.wait {
            return None;
        }
        let up: Vec<usize> = (0..reached.len())
            .filter(|&i| reached[i] && self.hosts[i].is_some())
            .collect();
        if up.is_empty() {
            return None;
        }
        let what = match client.does {
            Does::Writes => match client.again.clone() {
                Some(again) => {
                    self.counts.retries += 1;
                    What::Command {
                        key: again.key,
                        principal: Vec::new(),
                        tenant: Vec::new(),
                        idem: Some(again.idem),
                        command: again.command,
                        promise: again.promise,
                    }
                }
                None if self.rng.chance(plan.write.0, plan.write.1) => {
                    let key = KEYS[self.rng.below(KEYS.len() as u64) as usize].to_vec();
                    let command = match self.rng.below(10) {
                        0..=5 => Command::Deposit(self.rng.range(1, 100)),
                        6..=8 => Command::Withdraw(self.rng.range(1, 150)),
                        _ => Command::Touch,
                    };
                    let idem = self.rng.chance(3, 4).then(|| {
                        self.next_idem += 1;
                        IdemKey(self.next_idem)
                    });
                    let promise = if self.memory_acks && self.rng.chance(1, 2) {
                        Promise::Replicated
                    } else {
                        Promise::Durable
                    };
                    What::Command {
                        key,
                        principal: Vec::new(),
                        tenant: Vec::new(),
                        idem,
                        command,
                        promise,
                    }
                }
                None => return None,
            },
            Does::Reads if self.rng.chance(plan.read.0, plan.read.1) => {
                let key = KEYS[self.rng.below(KEYS.len() as u64) as usize].to_vec();
                let query = if self.rng.chance(1, 4) {
                    Query::Total
                } else {
                    Query::Balance
                };
                let promise = if self.memory_acks && self.rng.chance(1, 2) {
                    Promise::Replicated
                } else {
                    Promise::Durable
                };
                What::Query {
                    key,
                    principal: Vec::new(),
                    tenant: Vec::new(),
                    after: None,
                    after_incarnation: None,
                    query,
                    promise,
                }
            }
            Does::Reads => return None,
            Does::Follows(k) if client.subscribed.is_none() && self.rng.chance(1, 4) => {
                let promise = if self.memory_acks && k == 1 {
                    Promise::Replicated
                } else {
                    Promise::Durable
                };
                What::Subscribe {
                    key: FOLLOWED[k].to_vec(),
                    after: if client.resume {
                        client.follow.mark()
                    } else {
                        None
                    },
                    after_incarnation: if promise == Promise::Replicated && client.resume {
                        client.last_incarnation
                    } else {
                        None
                    },
                    promise,
                }
            }
            Does::Follows(_) => return None,
        };
        let target = self.clients[c].target;
        let node = if reached.get(target).copied().unwrap_or(false)
            && self.hosts[target].is_some()
            && !self.rng.chance(1, 10)
        {
            target
        } else {
            up[self.rng.below(up.len() as u64) as usize]
        };
        Some((node, what))
    }

    /// Client `c` asks replica `node` for `what`. `now` is the replica's
    /// clock.
    #[allow(
        clippy::too_many_arguments,
        reason = "a request and the replica it goes to"
    )]
    pub(crate) fn ask(
        &mut self,
        c: usize,
        node: usize,
        what: What,
        replica: &mut Replica,
        now: Nanos,
        out: &mut Vec<Output>,
        protocol: &mut History,
    ) {
        let _ = self.submit(Some(c), node, what, replica, now, out, protocol);
    }

    /// Submits a cluster-wide read-only write fence at `fence_epoch` through
    /// replica `node`'s [`Member`].
    pub(crate) fn fence_read_only(
        &mut self,
        node: usize,
        fence_epoch: u64,
        replica: &mut Replica,
        out: &mut Vec<Output>,
    ) -> Result<Lsn, Refusal> {
        let Some(host) = self.hosts.get_mut(node).and_then(Option::as_mut) else {
            return Err(Refusal::new(RefusalCode::Stopped, "the replica is down"));
        };
        host.member.fence_read_only(replica, fence_epoch, out)
    }

    /// Submits a cluster-wide unfence at strictly higher `new_epoch` through
    /// replica `node`'s [`Member`].
    pub(crate) fn unfence_read_only(
        &mut self,
        node: usize,
        new_epoch: u64,
        replica: &mut Replica,
        out: &mut Vec<Output>,
    ) -> Result<Lsn, Refusal> {
        let Some(host) = self.hosts.get_mut(node).and_then(Option::as_mut) else {
            return Err(Refusal::new(RefusalCode::Stopped, "the replica is down"));
        };
        host.member.unfence_read_only(replica, new_epoch, out)
    }

    /// Submits a request directly on behalf of a scenario (not tied to any
    /// built-in client), returning the request token so its outcome can be
    /// taken with [`Served::take_direct`].
    #[allow(
        clippy::too_many_arguments,
        reason = "a request and the replica it goes to"
    )]
    pub(crate) fn ask_direct(
        &mut self,
        node: usize,
        what: What,
        replica: &mut Replica,
        now: Nanos,
        out: &mut Vec<Output>,
        protocol: &mut History,
    ) -> Option<u64> {
        self.submit(None, node, what, replica, now, out, protocol)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "a request and the replica it goes to"
    )]
    fn submit(
        &mut self,
        client: Option<usize>,
        node: usize,
        what: What,
        replica: &mut Replica,
        now: Nanos,
        out: &mut Vec<Output>,
        protocol: &mut History,
    ) -> Option<u64> {
        self.hosts[node].as_ref()?;
        let token = self.next_token;
        self.next_token += 1;
        let invoked = protocol.next();
        // Recorded first: the member may answer at once.
        self.asked.insert(
            token,
            Asked {
                client,
                node,
                what: what.clone(),
                invoked,
                live: false,
            },
        );
        if let Some(c) = client {
            self.clients[c].open = Some((token, self.now));
        }
        self.mix((token << 8) ^ node as u64);
        let host = self.hosts[node].as_mut()?;
        match what {
            What::Command {
                key,
                principal,
                tenant,
                idem,
                command,
                promise,
            } => {
                self.counts.commands += 1;
                let caller = Caller::new(&key, &principal, &tenant);
                host.member
                    .command_with(token, &caller, idem, command, promise);
            }
            What::Query {
                key,
                principal,
                tenant,
                after,
                after_incarnation,
                query,
                promise,
            } => {
                let caller = Caller::new(&key, &principal, &tenant);
                host.member.query_with(
                    replica,
                    now,
                    token,
                    &caller,
                    after,
                    after_incarnation,
                    query,
                    promise,
                    out,
                );
            }
            What::Subscribe {
                key,
                after,
                after_incarnation,
                promise,
            } => match after {
                Some(after) => host.member.subscribe_after_with(
                    replica,
                    token,
                    &key,
                    after,
                    after_incarnation,
                    promise,
                ),
                None => host.member.subscribe_with(token, &key, promise),
            },
            What::WaitDurable { incarnation, lsn } => {
                host.member.wait_durable(token, incarnation, lsn);
            }
            What::Boundaries { since } => {
                host.member.boundaries(token, since);
            }
        }
        Some(token)
    }

    /// Holds every replica that `up` says runs to having answered every
    /// request made of it: once the group has settled there must be none
    /// left.
    pub(crate) fn unanswered(&self, up: &[bool], protocol: &mut History) {
        for (token, a) in &self.asked {
            if !a.live && up[a.node] {
                protocol.broke(
                    ClusterRule::Engine(Rule::Answers),
                    format!(
                        "request {token} to replica {} had no answer once the group settled",
                        a.node
                    ),
                );
            }
        }
    }

    // ----- Checking against the settled log -----

    /// Takes the copies of the partition as they stand at the end: each
    /// standby brought up to its read point, each engine, and every
    /// snapshot that reads back intact.
    pub(crate) fn last_copies(&mut self) {
        for i in 0..self.hosts.len() {
            let Some(host) = self.hosts[i].as_mut() else {
                continue;
            };
            for _ in 0..4096 {
                if !matches!(host.standby.step(), Ok(true)) {
                    break;
                }
            }
            let mut bytes = Vec::new();
            host.standby.core().snapshot(&mut bytes);
            let at = host.standby.core().applied();
            self.copies.push(Copy {
                at,
                bytes,
                rule: Rule::Diverged,
                what: format!("the standby of replica {i}"),
            });
            if let Some(engine) = host.member.engine() {
                let mut bytes = Vec::new();
                engine.core().snapshot(&mut bytes);
                self.copies.push(Copy {
                    at: engine.core().applied(),
                    bytes,
                    rule: Rule::Diverged,
                    what: format!("the engine of replica {i}"),
                });
            }
        }
        for i in 0..self.files.len() {
            for (at, bytes) in self.files[i].intact().unwrap_or_default() {
                self.copies.push(Copy {
                    at,
                    bytes,
                    rule: Rule::Fallback,
                    what: format!("the snapshot at {at} on replica {i}"),
                });
            }
        }
    }

    /// Checks what clients were told, and every copy of the partition,
    /// against `log`, the log the group settled on.
    pub(crate) fn check(&mut self, log: &[Batch], protocol: &mut History) {
        let records: Vec<&[u8]> = log.iter().flat_map(|b| batch_records(&b.bytes)).collect();
        let end = Lsn(records.len() as u64);
        let at = |p: Lsn| -> Option<&[u8]> {
            let k = usize::try_from(p.0).ok()?.checked_sub(1)?;
            records.get(k).copied()
        };

        // Every record is an engine's, and each idempotency key is decided
        // once per routing key and caller scope. Group and incarnation records
        // must each stand alone in a batch carrying their own mark.
        type DecidedKey<'a> = (u128, &'a [u8], Option<&'a [u8]>);
        let mut decided: BTreeMap<DecidedKey<'_>, Lsn> = BTreeMap::new();
        let mut lsn_cursor = 0u64;
        for b in log {
            for record in batch_records(&b.bytes) {
                lsn_cursor += 1;
                let p = Lsn(lsn_cursor);
                match RecordView::parse(record) {
                    Err(e) => protocol.broke(
                        ClusterRule::Engine(Rule::Invented),
                        format!("the record at {p} is not one an engine writes: {e}"),
                    ),
                    Ok(view) if view.incarnation.is_some() => {
                        if b.mark != BatchMark::Incarnation || b.header.count != 1 {
                            protocol.broke(
                                ClusterRule::IncarnationAgreement,
                                format!(
                                    "the incarnation record at {p} is not alone in an incarnation-marked batch"
                                ),
                            );
                        }
                    }
                    Ok(view) if view.body.is_some() => {
                        if b.mark != BatchMark::Group || b.header.count != 1 {
                            protocol.broke(
                                ClusterRule::Engine(Rule::Invented),
                                format!("the group record at {p} is not alone in a marked batch"),
                            );
                        }
                    }
                    Ok(view) => {
                        if b.mark != BatchMark::Plain {
                            protocol.broke(
                                ClusterRule::Engine(Rule::Invented),
                                format!(
                                    "the control-marked batch at {p} holds a plain application record"
                                ),
                            );
                        }
                        if let Some(idem) = view.idem
                            && let Some(q) = decided.insert((idem.0, view.key, view.scope), p)
                        {
                            protocol.broke(
                                ClusterRule::Engine(Rule::Duplicate),
                                format!(
                                    "idempotency key {} was decided at {q} and again at {p}",
                                    idem.0
                                ),
                            );
                            if !protocol.settled_boundaries.is_empty() {
                                protocol.broke(
                                    ClusterRule::MemoryOneOutcome,
                                    format!(
                                        "idempotency key {} appeared at both {q} and {p} in the settled log",
                                        idem.0
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }

        let settled_boundaries = protocol.settled_boundaries.clone();
        let is_lost_in_settled = |inc: u32, pos: u64| -> bool {
            settled_boundaries
                .get(&inc)
                .is_some_and(|&(boundary, _, _)| pos > boundary)
        };

        // Track every idempotency key whose `Promise::Replicated` answer in an
        // earlier incarnation `i` was lost past closed boundary `H_i`, so we
        // can verify `M5`: a later incarnation `j > i` must never answer
        // `duplicate == true` from the lost entry without a genuine settled
        // record decided after `H_i`.
        type LostIdemKey<'a> = (u128, &'a [u8], &'a [u8]);
        let mut lost_replicated_idem: BTreeMap<LostIdemKey<'_>, (u32, u64)> = BTreeMap::new();
        for t in &self.told {
            if t.promise == Promise::Replicated
                && is_lost_in_settled(t.incarnation, t.position.0)
                && let Some(idem) = t.idem
                && let Some(&(boundary, _, _)) = protocol.settled_boundaries.get(&t.incarnation)
            {
                lost_replicated_idem
                    .entry((idem.0, &t.key, &t.scope))
                    .and_modify(|prev| {
                        if t.incarnation > prev.0 {
                            *prev = (t.incarnation, boundary);
                        }
                    })
                    .or_insert((t.incarnation, boundary));
            }
        }

        // Every command acknowledged is in the log where it was told, unless it
        // was a `Promise::Replicated` answer past a closed incarnation boundary
        // (M2, M3, M5).
        for t in &self.told {
            self.counts.records += 1;
            let lost_by_incarnation =
                t.promise == Promise::Replicated && is_lost_in_settled(t.incarnation, t.position.0);
            if lost_by_incarnation {
                // Every settled LSN above `H_i` belongs to incarnation `>= i + 1`
                // (possibly including a fresh retry of the same idempotency key).
                continue;
            }
            if t.duplicate
                && let Some(idem) = t.idem
                && let Some(&(lost_inc, lost_boundary)) =
                    lost_replicated_idem.get(&(idem.0, &t.key, &t.scope))
                && t.incarnation > lost_inc
            {
                let scope_opt = (!t.scope.is_empty()).then_some(t.scope.as_slice());
                let settled_at = decided.get(&(idem.0, t.key.as_slice(), scope_opt)).copied();
                if settled_at != Some(t.position) || t.position.0 <= lost_boundary {
                    protocol.broke(
                        ClusterRule::MemoryOneOutcome,
                        format!(
                            "command {} in incarnation {} answered duplicate at {} for idempotency key {} lost in incarnation {} (boundary {}, settled at {:?})",
                            t.token,
                            t.incarnation,
                            t.position,
                            idem.0,
                            lost_inc,
                            lost_boundary,
                            settled_at
                        ),
                    );
                }
            }
            let rule = if t.duplicate {
                Rule::Duplicate
            } else {
                Rule::Lost
            };
            match at(t.position) {
                // One that writes no record is acknowledged where it was
                // decided, which may be before the first record.
                _ if !t.owns && t.position <= end => {}
                None => {
                    if t.promise == Promise::Replicated {
                        protocol.broke(
                            ClusterRule::MemoryKept,
                            format!(
                                "replicated command {} at {} (incarnation {}) was lost without a closing boundary below it",
                                t.token, t.position, t.incarnation
                            ),
                        );
                        protocol.broke(
                            ClusterRule::MemoryReported,
                            format!(
                                "replicated command {} at {} (incarnation {}) was lost unreported",
                                t.token, t.position, t.incarnation
                            ),
                        );
                    } else {
                        protocol.broke(
                            ClusterRule::Engine(Rule::Lost),
                            format!(
                                "command {} was acknowledged at {}, past the end of the log at {end}",
                                t.token, t.position
                            ),
                        );
                        if !protocol.settled_boundaries.is_empty() {
                            protocol.broke(
                                ClusterRule::DefaultUntouched,
                                format!(
                                    "durable command {} at {} was lost across an incarnation change",
                                    t.token, t.position
                                ),
                            );
                        }
                    }
                }
                Some(record) if !is_record_of(record, &t.key, t.idem, &t.scope, &t.reply) => {
                    if t.promise == Promise::Replicated {
                        protocol.broke(
                            ClusterRule::MemoryKept,
                            format!(
                                "replicated command {} at {} (incarnation {}) was replaced without a closing boundary below it",
                                t.token, t.position, t.incarnation
                            ),
                        );
                    } else {
                        protocol.broke(
                            ClusterRule::Engine(rule),
                            format!(
                                "command {} was acknowledged at {}, which holds another record",
                                t.token, t.position
                            ),
                        );
                        if t.duplicate && !protocol.settled_boundaries.is_empty() {
                            protocol.broke(
                                ClusterRule::MemoryOneOutcome,
                                format!(
                                    "duplicate command {} at {} (incarnation {}) does not match the settled log",
                                    t.token, t.position, t.incarnation
                                ),
                            );
                        }
                    }
                }
                Some(_) => {
                    if t.idem.is_none()
                        && t.owns
                        && let Some(record) = at(t.position)
                        && let Ok(view) = RecordView::parse(record)
                    {
                        let codec_ctx = CodecCtx::new(
                            self.cfg.partition,
                            view.key,
                            Position {
                                partition: self.cfg.partition,
                                lsn: t.position,
                            },
                        );
                        let mut decoded = Vec::new();
                        let mut decode_ok = true;
                        let fact_count = view.fact_count();
                        for (idx, bytes) in view.facts().enumerate() {
                            let fact_ctx = codec_ctx.with_fact_position(idx as u32, fact_count);
                            match self.app.decode_fact(bytes, &fact_ctx) {
                                Ok(DecodeOutcome::Value(fact)) => decoded.push(fact),
                                _ => {
                                    decode_ok = false;
                                    break;
                                }
                            }
                        }
                        let facts_match = decode_ok
                            && match &t.command {
                                Command::Deposit(amount) => {
                                    let mut sum = 0u64;
                                    !decoded.is_empty()
                                        && decoded.iter().all(|f| match f {
                                            LedgerFact::Deposited(n) => {
                                                if let Some(next) = sum.checked_add(*n) {
                                                    sum = next;
                                                    true
                                                } else {
                                                    false
                                                }
                                            }
                                            _ => false,
                                        })
                                        && sum == *amount
                                }
                                Command::Withdraw(amount) => {
                                    matches!(decoded.as_slice(), [LedgerFact::Withdrawn(n)] if n == amount)
                                }
                                _ => true,
                            };
                        if !facts_match {
                            protocol.broke(
                                ClusterRule::Engine(rule),
                                format!(
                                    "unkeyed command {} ({:?}) at {} decoded facts {decoded:?} that do not match",
                                    t.token, t.command, t.position
                                ),
                            );
                        }
                    }
                }
            }
        }

        // Check M12: no stale position `(i, p > H_i)` was answered once
        // incarnation `i` had closed.
        for s in &self.stale_checks {
            let Some(&(boundary, _, _)) = protocol.settled_boundaries.get(&s.req_incarnation)
            else {
                continue;
            };
            if s.req_lsn <= boundary || s.engine_incarnation <= s.req_incarnation {
                continue;
            }
            if s.answered {
                protocol.broke(
                    ClusterRule::NoStalePosition,
                    format!(
                        "request {} naming stale position ({}, {}) past closed boundary {boundary} was answered in incarnation {}",
                        s.token, s.req_incarnation, s.req_lsn, s.engine_incarnation
                    ),
                );
            } else if s.refusal_code == Some(RefusalCode::PositionLost)
                && (s.refusal_incarnation != Some(s.req_incarnation)
                    || s.refusal_boundary != Some(Lsn(boundary)))
            {
                protocol.broke(
                    ClusterRule::NoStalePosition,
                    format!(
                        "request {} PositionLost reported ({:?}, {:?}), expected ({}, {boundary})",
                        s.token, s.refusal_incarnation, s.refusal_boundary, s.req_incarnation
                    ),
                );
            }
        }

        // Check M6: no active standby or intact snapshot stands past a closed
        // incarnation boundary.
        let chosen_boundaries: Vec<(u32, Lsn, u64)> = protocol
            .settled_boundaries
            .iter()
            .map(|(&inc, &(boundary, _, decided_at))| (inc, Lsn(boundary), decided_at))
            .collect();
        if !chosen_boundaries.is_empty() {
            for (i, host) in self.hosts.iter().enumerate() {
                if let Some(h) = host
                    && let Err(r) = h.standby.core().check_snapshot_against(&chosen_boundaries)
                {
                    protocol.broke(
                        ClusterRule::ReaderBoundary,
                        format!(
                            "standby of replica {i} stands past a closed boundary: {}",
                            r.detail
                        ),
                    );
                }
            }
            for (i, files) in self.files.iter().enumerate() {
                for (snap_at, bytes) in files.intact().unwrap_or_default() {
                    if let Ok(core) = Core::restore(
                        self.app.clone(),
                        self.cfg.partition,
                        self.cfg.idem_entries,
                        self.cfg.idem_bytes,
                        snap_at,
                        &bytes,
                    ) && let Err(r) = core.check_snapshot_against(&chosen_boundaries)
                    {
                        protocol.broke(
                            ClusterRule::ReaderBoundary,
                            format!(
                                "snapshot at {snap_at} on replica {i} stands past a closed boundary: {}",
                                r.detail
                            ),
                        );
                    }
                }
            }
        }

        // Every item is one its record published at (position, fact), and every
        // follower got every item for its account from where it first
        // subscribed to the last item it got, across every failover.
        let app = self.app.clone();
        let partition = self.cfg.partition;
        let publishes = |p: Lsn, key: &[u8]| -> Vec<(MarkFact, Vec<u8>)> {
            let Some(raw) = at(p) else {
                return Vec::new();
            };
            let Ok(view) = RecordView::parse(raw) else {
                return Vec::new();
            };
            if view.key != key {
                return Vec::new();
            }
            let codec_ctx = CodecCtx::new(partition, view.key, Position { partition, lsn: p });
            let mut items = Vec::new();
            let fact_count = view.fact_count();
            for (idx, bytes) in view.facts().enumerate() {
                let Some(fact_id) = u32::try_from(idx).ok().and_then(MarkFact::try_index) else {
                    break;
                };
                let fact_ctx = codec_ctx.with_fact_position(idx as u32, fact_count);
                let Ok(DecodeOutcome::Value(fact)) = app.decode_fact(bytes, &fact_ctx) else {
                    break;
                };
                let mut buf = zr_core::PublishBuf::new();
                app.publish(view.key, &fact, &mut zr_core::Publish::new(&mut buf));
                for (topic, body) in buf.iter() {
                    if topic == key {
                        items.push((fact_id, body.to_vec()));
                    }
                }
            }
            items
        };
        for g in &self.got {
            if g.promise == Promise::Replicated
                && is_lost_in_settled(g.incarnation, g.place.lsn().0)
            {
                continue;
            }
            self.counts.records += 1;
            let expected = publishes(g.place.lsn(), &g.key);
            let matched = expected
                .iter()
                .any(|(f, b)| *f == g.place.fact() && b.as_slice() == &g.body[..]);
            if !matched {
                protocol.broke(
                    ClusterRule::Engine(Rule::Answers),
                    format!(
                        "subscription {} got an item at {:?} that the settled log does not publish there",
                        g.token, g.place
                    ),
                );
            }
        }
        for (c, client) in self.clients.iter().enumerate() {
            let (Does::Follows(k), Some(first)) = (client.does, client.first) else {
                continue;
            };
            if self.memory_acks && k == 1 && !protocol.settled_boundaries.is_empty() {
                // Opt-in replicated follower may have seen items past a closed
                // boundary that were later cut; default follower (`k == 0`) is
                // always checked for complete gapless delivery.
                continue;
            }
            let got: BTreeSet<(Lsn, MarkFact)> = self
                .got
                .iter()
                .filter(|g| g.client == c)
                .map(|g| (g.place.lsn(), g.place.fact()))
                .collect();
            let Some(&upto) = got.last() else {
                continue;
            };
            let mut missed = Vec::new();
            for lsn in (first.0 + 1..=upto.0.0).map(Lsn) {
                for (fact_id, _) in publishes(lsn, FOLLOWED[k]) {
                    if (lsn, fact_id) <= upto && !got.contains(&(lsn, fact_id)) {
                        missed.push((lsn, fact_id));
                    }
                }
            }
            if let Some((p, f)) = missed.first() {
                protocol.broke(
                    ClusterRule::Engine(Rule::Answers),
                    format!(
                        "the follower of {:?} missed {} item(s) between {first} and {:?}, the first at ({p}, {f:?})",
                        String::from_utf8_lossy(FOLLOWED[k]),
                        missed.len(),
                        upto
                    ),
                );
            }
        }

        // A default (Durable) query sees every Durable command acknowledged
        // before it was asked; a kept Replicated query sees every kept command
        // in its incarnation acknowledged before it was asked.
        let mut durable_acked: Vec<(u64, Lsn)> = self
            .told
            .iter()
            .filter(|t| t.promise == Promise::Durable)
            .map(|t| (t.answered, t.position))
            .collect();
        durable_acked.sort_unstable();
        let mut durable_highest = Vec::with_capacity(durable_acked.len());
        let mut top = Lsn::ZERO;
        for &(_, p) in &durable_acked {
            top = top.max(p);
            durable_highest.push(top);
        }
        for q in &self.answered {
            if q.promise == Promise::Replicated && is_lost_in_settled(q.incarnation, q.position.0) {
                continue;
            }
            let before = durable_acked.partition_point(|&(seq, _)| seq < q.invoked);
            if before > 0 && durable_highest[before - 1] > q.position {
                protocol.broke(
                    ClusterRule::Linearizable,
                    format!(
                        "query {} was answered as of {}, and a durable command at {} had been acknowledged before it was asked",
                        q.token,
                        q.position,
                        durable_highest[before - 1]
                    ),
                );
            }
        }

        self.replay(&records, &durable_acked, &durable_highest, protocol);
    }

    /// Replays the settled log, comparing each copy of the partition, each
    /// query's answer, each accepted command's reply, and each
    /// `Rejection::Insufficient` against the state at its valid positions.
    fn replay(
        &mut self,
        records: &[&[u8]],
        durable_acked: &[(u64, Lsn)],
        durable_highest: &[Lsn],
        protocol: &mut History,
    ) {
        enum Want {
            Copy(usize),
            Query(usize),
            Told(usize),
        }
        let mut wants: Vec<(Lsn, Want)> = (0..self.copies.len())
            .map(|k| (self.copies[k].at, Want::Copy(k)))
            .chain((0..self.answered.len()).filter_map(|k| {
                let q = &self.answered[k];
                let lost = q.promise == Promise::Replicated
                    && protocol
                        .settled_boundaries
                        .get(&q.incarnation)
                        .is_some_and(|&(b, _, _)| q.position.0 > b);
                (!lost).then_some((q.position, Want::Query(k)))
            }))
            .chain((0..self.told.len()).filter_map(|k| {
                let t = &self.told[k];
                let lost = t.promise == Promise::Replicated
                    && protocol
                        .settled_boundaries
                        .get(&t.incarnation)
                        .is_some_and(|&(b, _, _)| t.position.0 > b);
                (!lost).then_some((t.position, Want::Told(k)))
            }))
            .collect();
        wants.sort_by_key(|(at, _)| *at);
        let end = Lsn(records.len() as u64);

        // Pre-validate and schedule `Rejection::Insufficient` checks across
        // `[min_lsn, max_lsn]`.
        let mut reject_checks: Vec<(usize, u64, u64, u64, bool)> = Vec::new();
        for (k, r) in self.rejected.iter().enumerate() {
            let lost = r.promise == Promise::Replicated
                && protocol
                    .settled_boundaries
                    .get(&r.incarnation)
                    .is_some_and(|&(b, _, _)| r.commit_at_answer.0 > b);
            if lost {
                continue;
            }
            let Rejection::Insufficient { balance, wanted } = r.rejection else {
                continue;
            };
            let matches_cmd = matches!(&r.command, Command::Withdraw(cmd_wanted) if *cmd_wanted == wanted)
                && balance < wanted;
            if !matches_cmd {
                protocol.broke(
                    ClusterRule::Engine(Rule::Answers),
                    format!(
                        "rejected command {} ({:?}) reported inconsistent {:?}",
                        r.token, r.command, r.rejection
                    ),
                );
                continue;
            }
            let before = durable_acked.partition_point(|&(seq, _)| seq < r.invoked);
            let min_lsn = if before > 0 {
                durable_highest[before - 1].0
            } else {
                0
            };
            let max_lsn = r.commit_at_answer.min(end).0;
            reject_checks.push((k, min_lsn, max_lsn, balance, false));
        }
        reject_checks.sort_by_key(|&(_, min_lsn, _, _, _)| min_lsn);
        let mut next_rej = 0usize;
        let mut active_rejs: Vec<usize> = Vec::new();

        let mut core = self.core();
        let mut next = 0;
        let mut buf = Vec::new();
        for p in 0..=end.0 {
            if p > 0
                && let Err(e) = core.apply_record(Lsn(p), records[p as usize - 1])
            {
                return protocol.broke(
                    ClusterRule::Engine(Rule::Diverged),
                    format!("the settled log does not replay at {p}: {e}"),
                );
            }
            while let Some((at, want)) = wants.get(next).filter(|(at, _)| at.0 == p) {
                next += 1;
                match want {
                    Want::Copy(k) => {
                        let copy = &self.copies[*k];
                        self.counts.states += 1;
                        buf.clear();
                        core.snapshot(&mut buf);
                        if buf != copy.bytes {
                            protocol.broke(
                                ClusterRule::Engine(copy.rule),
                                format!(
                                    "{} at {at} is not what replaying the settled log gives",
                                    copy.what
                                ),
                            );
                        }
                    }
                    Want::Query(k) => {
                        let q = &self.answered[*k];
                        self.counts.records += 1;
                        let ctx = QueryCtx::new(self.cfg.partition, *at, &q.key, &[], &[]);
                        let want = self.app.query(core.state(), &q.query, &ctx);
                        if want != q.answer {
                            protocol.broke(
                                ClusterRule::Engine(Rule::Answers),
                                format!(
                                    "query {} was answered {:?} as of {at}, where the settled log gives {want:?}",
                                    q.token, q.answer
                                ),
                            );
                        }
                    }
                    Want::Told(k) => {
                        let t = &self.told[*k];
                        let want = Balance(core.state().balance(&t.key));
                        if want != t.balance {
                            protocol.broke(
                                ClusterRule::Engine(Rule::Answers),
                                format!(
                                    "command {} reply was {:?} at {at}, where the settled log gives {want:?}",
                                    t.token, t.balance
                                ),
                            );
                        }
                    }
                }
            }
            while next_rej < reject_checks.len() && reject_checks[next_rej].1 == p {
                if reject_checks[next_rej].1 <= reject_checks[next_rej].2 {
                    active_rejs.push(next_rej);
                }
                next_rej += 1;
            }
            active_rejs.retain(|&idx| {
                let (k, _, max_lsn, want_bal, ref mut matched) = reject_checks[idx];
                if p <= max_lsn {
                    if core.state().balance(&self.rejected[k].key) == want_bal {
                        *matched = true;
                        return false;
                    }
                    return p < max_lsn;
                }
                false
            });
        }
        for (k, min_lsn, max_lsn, want_bal, matched) in reject_checks {
            if !matched {
                let r = &self.rejected[k];
                protocol.broke(
                    ClusterRule::Engine(Rule::Answers),
                    format!(
                        "rejected command {} reported Insufficient balance {want_bal}, which never held in committed range {min_lsn}..={max_lsn}",
                        r.token
                    ),
                );
            }
        }
        for (at, want) in &wants[next..] {
            let (rule, what) = match want {
                Want::Copy(k) => (self.copies[*k].rule, self.copies[*k].what.clone()),
                Want::Query(k) => (Rule::Answers, format!("query {}", self.answered[*k].token)),
                Want::Told(k) => (Rule::Answers, format!("command {}", self.told[*k].token)),
            };
            protocol.broke(
                ClusterRule::Engine(rule),
                format!("{what} rests on position {at}, past the end of the settled log at {end}"),
            );
        }

        // Check attached views and sinks (`EveryNode` and `LeaderOnly`) against
        // the settled log.
        if let Some(mut followers) = self.followers.take() {
            let written: Vec<Vec<u8>> = records.iter().map(|r| r.to_vec()).collect();
            let mut bad = Vec::new();
            for (i, host_opt) in self.hosts.iter_mut().enumerate() {
                let Some(host) = host_opt.as_mut() else {
                    continue;
                };
                let ds = self.disks[i].stats();
                let media_damage = ds.rotted_bits + ds.lost_writes + ds.misdirected_writes > 0;
                let held = FollowHeld {
                    written: &written,
                    first: host.member.point().first(),
                    last: end,
                };
                for (k, slot) in host.slots.iter_mut().enumerate() {
                    if slot.is_leader_only() {
                        continue;
                    }
                    let skipped = self
                        .follower_skipped
                        .get(i)
                        .and_then(|v| v.get(k))
                        .copied()
                        .unwrap_or(false);
                    if skipped {
                        if slot.is_view() {
                            if let Some(store) = slot.store()
                                && view_checkpoint(store) > end
                            {
                                bad.push((
                                    Rule::View,
                                    format!(
                                        "replica {i} {} has its checkpoint past end {end}",
                                        slot.name
                                    ),
                                ));
                            }
                        } else if slot.is_sink()
                            && let Ok(held_records) =
                                followers.read_sink(k, &*self.disks[i].dir(&slot.dir))
                        {
                            for rec in &held_records {
                                let wrong = rec
                                    .lsn
                                    .0
                                    .checked_sub(1)
                                    .and_then(|idx| written.get(idx as usize));
                                let same = wrong.is_some_and(|payload| {
                                    zr_wal::parse_enveloped_record_view(payload).is_ok_and(
                                        |(_, v)| {
                                            v.at == rec.at
                                                && v.key == rec.key
                                                && v.facts().eq(rec.facts.iter().map(Vec::as_slice))
                                        },
                                    )
                                });
                                if !same {
                                    bad.push((
                                        Rule::Sink,
                                        format!(
                                            "replica {i} {} holds uncommitted or divergent record at {}",
                                            slot.name, rec.lsn
                                        ),
                                    ));
                                    break;
                                }
                            }
                        }
                        continue;
                    }
                    let dir = self.disks[i].dir(&slot.dir);
                    let mut slot_bad = Vec::new();
                    let _ = slot.check_with_options(
                        &self.app,
                        self.cfg.partition,
                        dir,
                        &held,
                        media_damage,
                        false,
                        &mut slot_bad,
                    );
                    for (rule, detail) in slot_bad {
                        bad.push((rule, format!("replica {i}: {detail}")));
                    }
                }
            }
            for k in 0..followers.slot_count() {
                if !followers.is_leader_sink(k) {
                    continue;
                }
                let dir = self.disks[0].dir(&format!("{SINK_DIR}/{k}"));
                let held_records = match followers.read_sink(k, &*dir) {
                    Ok(v) => v,
                    Err(e) => {
                        bad.push((
                            Rule::Sink,
                            format!("leader-only sink slot {k} cannot be read back: {e}"),
                        ));
                        continue;
                    }
                };
                let mut high = Lsn::ZERO;
                for rec in &held_records {
                    if let Some(wrong) =
                        compare_leader_only(rec, high, self.cfg.partition, &written, end)
                    {
                        bad.push((Rule::Sink, format!("leader-only sink slot {k} {wrong}")));
                        break;
                    }
                    high = high.max(rec.lsn);
                }
                let settled = self.follower_settled.get(k).copied().unwrap_or(Lsn::ZERO);
                if high < settled {
                    bad.push((
                        Rule::Sink,
                        format!(
                            "leader-only sink slot {k} was delivered up to {settled}, and what it holds ends at {high}"
                        ),
                    ));
                }
            }
            for (rule, detail) in bad {
                protocol.broke(ClusterRule::Engine(rule), detail);
            }
            self.followers = Some(followers);
        }
    }

    /// Checks that no resumed subscription ever continued past a record the
    /// subscriber did not have, and returns `(verified_resumes, read_state_lags)`.
    pub(crate) fn check_resumes(&self, log: &[Batch]) -> Result<(u64, u64), String> {
        let records: Vec<&[u8]> = log.iter().flat_map(|b| batch_records(&b.bytes)).collect();
        let at = |p: Lsn| -> Option<&[u8]> {
            let k = usize::try_from(p.0).ok()?.checked_sub(1)?;
            records.get(k).copied()
        };
        let partition = self.cfg.partition;
        let publishes = |p: Lsn, key: &[u8]| -> Vec<(MarkFact, Vec<u8>)> {
            let Some(raw) = at(p) else {
                return Vec::new();
            };
            let Ok(view) = RecordView::parse(raw) else {
                return Vec::new();
            };
            if view.key != key {
                return Vec::new();
            }
            let codec_ctx = CodecCtx::new(partition, view.key, Position { partition, lsn: p });
            let mut items = Vec::new();
            let fact_count = view.fact_count();
            for (idx, bytes) in view.facts().enumerate() {
                let Some(fact_id) = u32::try_from(idx).ok().and_then(MarkFact::try_index) else {
                    break;
                };
                let fact_ctx = codec_ctx.with_fact_position(idx as u32, fact_count);
                let Ok(DecodeOutcome::Value(fact)) = self.app.decode_fact(bytes, &fact_ctx) else {
                    break;
                };
                let mut buf = zr_core::PublishBuf::new();
                self.app
                    .publish(view.key, &fact, &mut zr_core::Publish::new(&mut buf));
                for (topic, body) in buf.iter() {
                    if topic == key {
                        items.push((fact_id, body.to_vec()));
                    }
                }
            }
            items
        };

        let mut verified = 0u64;
        let mut read_state = 0u64;
        for r in &self.resumes {
            if r.read_state {
                read_state += 1;
                continue;
            }
            let Some((first_push, first_body)) = &r.first_push else {
                continue;
            };
            // Only settled continuations anchor the committed prefix through `first_push`.
            let settled_first = publishes(first_push.lsn(), &r.key)
                .iter()
                .any(|(f, b)| *f == first_push.fact() && b.as_slice() == &first_body[..]);
            if !settled_first {
                continue;
            }
            verified += 1;
            if let Some(prev_body) = &r.last_body
                && r.asked.fact().as_index().is_some()
            {
                let kept = publishes(r.asked.lsn(), &r.key)
                    .iter()
                    .any(|(f, b)| *f == r.asked.fact() && b.as_slice() == &prev_body[..]);
                if !kept {
                    return Err(format!(
                        "resumed subscription {} continued to {:?} after {:?}, whose item was cut off or replaced in the settled log",
                        r.token, first_push, r.asked
                    ));
                }
            }
            let start = r.asked.lsn().0.max(1);
            for lsn in (start..=first_push.lsn().0).map(Lsn) {
                for (fact_id, _) in publishes(lsn, &r.key) {
                    let place = Place::new(
                        zr_core::Position {
                            partition: self.cfg.partition,
                            lsn,
                        },
                        fact_id,
                    );
                    if place > r.asked && place < *first_push {
                        return Err(format!(
                            "resumed subscription {} skipped committed item at {:?} between {:?} and {:?}",
                            r.token, place, r.asked, first_push
                        ));
                    }
                }
            }
        }
        Ok((verified, read_state))
    }
}
