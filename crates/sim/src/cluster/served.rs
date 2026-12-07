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
use zr_cluster::{Bounded, OpenReader, Output, ReadPoint, Replica};
use zr_core::record::{RecordView, put_var};
use zr_core::{
    App, ApplyCtx, CodecError, DecideCtx, Fact as MarkFact, Follow, IdemKey, LogReader, Lsn, Mark,
    Nanos, Next, PartitionId, Place, QueryCtx, Refusal, RefusalCode, Timer, Timestamp,
};
use zr_engine::{
    Caller, CatchUpFollower, Core, Delivery, Durability, EngineConfig, Follower, Member, Outcome,
    Replica as Standby,
};
use zr_io::SimDisk;
use zr_testkit::Ledger;
use zr_testkit::ledger::{Answer, Balance, Command, Fact as LedgerFact, Query, Rejection, State};
use zr_wal::batch::batch_records;

use super::history::{Batch, ClusterRule, History};
use super::store::{CLUSTER_SNAP_DIR, Held};
use super::{ClusterPlan, MS};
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

    fn encode_fact(&self, fact: &LedgerFact, out: &mut Vec<u8>) {
        self.0.encode_fact(fact, out);
    }

    fn decode_fact(&self, bytes: &[u8]) -> Result<LedgerFact, CodecError> {
        self.0.decode_fact(bytes)
    }

    fn encode_reply(&self, reply: &Balance, out: &mut Vec<u8>) {
        self.0.encode_reply(reply, out);
    }

    fn decode_reply(&self, bytes: &[u8]) -> Result<Balance, CodecError> {
        self.0.decode_reply(bytes)
    }

    fn snapshot(&self, state: &State, out: &mut Vec<u8>) -> bool {
        self.0.snapshot(state, out)
    }

    fn restore(&self, partition: PartitionId, bytes: &[u8]) -> Result<State, CodecError> {
        self.0.restore(partition, bytes)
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
        Outcome::Refused(refusal) => Outcome::Refused(refusal),
        _ => Outcome::Refused(Refusal::new(RefusalCode::Internal, "unexpected outcome")),
    }
}

/// What runs beside one replica while it is up.
struct Host {
    member: Member<ServedLedger, u64>,
    standby: Standby<ServedLedger>,
    open: OpenReader,
    /// The catch-ups of the engine, while the replica has one.
    catch_up: Option<CatchUpFollower<u64>>,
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
    },
    Query {
        key: Vec<u8>,
        principal: Vec<u8>,
        tenant: Vec<u8>,
        query: Query,
    },
    Subscribe {
        key: Vec<u8>,
        after: Option<Mark>,
    },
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
    /// Encoded caller scope (`varint(len(tenant)) || tenant || principal`) for
    /// keyed commands; empty when unkeyed.
    scope: Vec<u8>,
    /// Whether it owns a record: a command with no idempotency key that
    /// causes no facts, as a touch, writes none, and is acknowledged at the
    /// position it was decided at.
    owns: bool,
    position: Lsn,
    reply: Vec<u8>,
    duplicate: bool,
    /// When it was answered, in the order of events.
    answered: u64,
}

/// A query answered.
struct Answered {
    token: u64,
    key: Vec<u8>,
    query: Query,
    position: Lsn,
    answer: Answer,
    invoked: u64,
}

/// An item delivered.
struct Got {
    client: usize,
    token: u64,
    key: Bytes,
    place: Place,
    body: Bytes,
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
    files: Vec<SnapshotFiles>,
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
    direct: BTreeMap<u64, Outcome<Ledger>>,
    next_token: u64,
    next_idem: u128,
    told: Vec<Told>,
    answered: Vec<Answered>,
    got: Vec<Got>,
    resumes: Vec<ResumedCheck>,
    copies: Vec<Copy>,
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
}

/// The position an outcome carries, if it carries one.
fn position(outcome: &Outcome<ServedLedger>) -> Option<Lsn> {
    match outcome {
        Outcome::Accepted { position, .. }
        | Outcome::Answer { position, .. }
        | Outcome::Lagged { position, .. } => Some(position.lsn),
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
            node_ids,
            slot_of,
            stints: vec![0; n],
            hosts: (0..n).map(|_| None).collect(),
            files,
            every,
            clients,
            asked: BTreeMap::new(),
            direct: BTreeMap::new(),
            next_token: 1,
            next_idem: 1,
            told: Vec::new(),
            answered: Vec::new(),
            got: Vec::new(),
            resumes: Vec::new(),
            copies: Vec::new(),
            held: BTreeMap::new(),
            lost: BTreeMap::new(),
            durable_base: BTreeMap::new(),
            lost_base: BTreeMap::new(),
            durable: BTreeSet::new(),
            now: 0,
            counts: ServedCounts::default(),
            notes: Vec::new(),
            digest: 0,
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

    /// Takes the released outcome for a request submitted directly, if ready.
    pub(crate) fn take_direct(&mut self, token: u64) -> Option<Outcome<Ledger>> {
        self.direct.remove(&token)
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
    /// newest snapshot on its disk, each reading the log through `open`,
    /// which its store gave.
    pub(crate) fn started(&mut self, i: usize, open: OpenReader, protocol: &mut History) {
        let point = ReadPoint::new();
        match self.standby(i, &open, &point) {
            Ok(standby) => {
                let member = Member::new(self.cfg.clone(), point, open.clone());
                self.hosts[i] = Some(Host {
                    member,
                    standby,
                    open,
                    catch_up: None,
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
        let Some(host) = self.hosts[i].as_mut() else {
            return;
        };
        replica.snapshot_saved(host.standby.newest());
        let wanted = host.member.point().release_wanted();
        replica.release(now, Lsn(wanted.0.saturating_sub(1)), out);
    }

    /// Replica `i` went down: what its clients waited for has an unknown
    /// outcome, and its subscriptions are gone.
    pub(crate) fn down(&mut self, i: usize) {
        let Some(host) = self.hosts[i].take() else {
            return;
        };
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
                    ..
                } if current => client.again = Some(Again { key, idem, command }),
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
    pub(crate) fn after(
        &mut self,
        i: usize,
        now: Nanos,
        t: Nanos,
        replica: &mut Replica,
        out: &mut Vec<Output>,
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
        if host.standby.core().applied() < replica.base() {
            // A snapshot from a peer was installed, and the log now starts
            // past the standby: it starts again from the newest snapshot.
            let (open, point) = (host.open.clone(), host.member.point().clone());
            match self.standby(i, &open, &point) {
                Ok(standby) if standby.core().applied() >= replica.base() => {
                    let at = standby.core().applied();
                    if let Some(host) = self.hosts[i].as_mut() {
                        host.standby = standby;
                    }
                    self.counts.restored += 1;
                    self.notes
                        .push(format!("replica {i}: its standby starts again at {at}"));
                }
                Ok(standby) => protocol.broke(
                    ClusterRule::Engine(Rule::Fallback),
                    format!(
                        "replica {i}'s log starts after {}, and its newest snapshot is at {}",
                        replica.base(),
                        standby.core().applied()
                    ),
                ),
                Err(e) => protocol.broke(
                    ClusterRule::Engine(Rule::Fallback),
                    format!("replica {i} could not start its standby again: {e}"),
                ),
            }
        }
        let Some(host) = self.hosts[i].as_mut() else {
            return written;
        };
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
        if failed.is_none()
            && let Err(e) = host.standby.release(Lsn(u64::MAX))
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
        for (token, key, place, body) in got {
            self.counts.caught_up += 1;
            self.item(i, token, key, place, body, replica, protocol);
        }
        self.drain(i, replica, protocol, false);
    }

    /// Looks at everything replica `i`'s member releases. `quiet` says that
    /// it had no engine before this call and has none now.
    fn drain(&mut self, i: usize, replica: &Replica, protocol: &mut History, quiet: bool) {
        loop {
            let Some((token, outcome)) = self.hosts[i]
                .as_mut()
                .and_then(|host| host.member.next_outcome())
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
                Outcome::Push { key, place, body } => {
                    self.item(i, token, key, place, body, replica, protocol)
                }
                outcome => self.released(i, token, outcome, replica, protocol),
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
        reason = "an item, where it came from and the history it goes to"
    )]
    fn item(
        &mut self,
        i: usize,
        token: u64,
        key: Bytes,
        place: Place,
        body: Bytes,
        replica: &Replica,
        protocol: &mut History,
    ) {
        let position = place.lsn();
        self.check_early(i, token, "an item", position, replica, protocol);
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
        if let Some(last) = client.last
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
        });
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
            _ => client.target = random,
        }
    }

    /// An answer, or the end of a subscription.
    fn released(
        &mut self,
        i: usize,
        token: u64,
        outcome: Outcome<ServedLedger>,
        replica: &Replica,
        protocol: &mut History,
    ) {
        if let Some(p) = position(&outcome) {
            self.check_early(i, token, name(&outcome), p, replica, protocol);
        }
        let Some(mut a) = self.asked.remove(&token) else {
            return protocol.broke(
                ClusterRule::Engine(Rule::Answers),
                format!(
                    "replica {i} released {} for {token}, which it holds no request for",
                    name(&outcome)
                ),
            );
        };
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
                },
                Outcome::Accepted {
                    position,
                    reply,
                    duplicate,
                },
            ) => {
                let mut stored = Vec::new();
                self.app.encode_reply(reply, &mut stored);
                self.counts.accepted += 1;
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
                self.told.push(Told {
                    token,
                    key: key.clone(),
                    idem: *idem,
                    scope,
                    owns: idem.is_some() || *command != Command::Touch,
                    position: position.lsn,
                    reply: stored,
                    duplicate: *duplicate,
                    answered: seq,
                });
            }
            (What::Command { idem, .. }, Outcome::Rejected(_)) => {
                self.counts.rejected += 1;
                if let Some(c) = c {
                    let client = &mut self.clients[c];
                    if current || client.again.as_ref().map(|g| g.idem) == *idem {
                        client.again = None;
                    }
                }
            }
            (
                What::Command {
                    key, idem, command, ..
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
                });
            }
            (What::Subscribe { key, after }, Outcome::Subscribed { mark }) => {
                let resumed = after.is_some();
                if let Some(c) = c {
                    let client = &mut self.clients[c];
                    client.follow.subscribed(*mark);
                    if !resumed {
                        client.first = Some(mark.lsn());
                        client.last = Some(mark.place);
                        client.last_body = None;
                        client.active_resume = None;
                    } else {
                        if client.ended_at != Some(i) {
                            self.counts.resumed += 1;
                        }
                        let last_body = if client.last == Some(mark.place) {
                            client.last_body.clone()
                        } else {
                            None
                        };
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
            (What::Query { .. } | What::Subscribe { .. }, Outcome::Refused(r)) => {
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
            self.direct.insert(token, ledger_outcome(outcome));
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
                    ..
                }) => Some(Again {
                    key: key.clone(),
                    idem: *idem,
                    command: command.clone(),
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
                    What::Command {
                        key,
                        principal: Vec::new(),
                        tenant: Vec::new(),
                        idem,
                        command,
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
                What::Query {
                    key,
                    principal: Vec::new(),
                    tenant: Vec::new(),
                    query,
                }
            }
            Does::Reads => return None,
            Does::Follows(k) if client.subscribed.is_none() && self.rng.chance(1, 4) => {
                What::Subscribe {
                    key: FOLLOWED[k].to_vec(),
                    after: if client.resume {
                        client.follow.mark()
                    } else {
                        None
                    },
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
            } => {
                self.counts.commands += 1;
                let caller = Caller::new(&key, &principal, &tenant);
                host.member.command(token, &caller, idem, command);
            }
            What::Query {
                key,
                principal,
                tenant,
                query,
            } => {
                let caller = Caller::new(&key, &principal, &tenant);
                host.member
                    .query(replica, now, token, &caller, None, query, out);
            }
            What::Subscribe { key, after } => match after {
                Some(after) => host.member.subscribe_after(replica, token, &key, after),
                None => host.member.subscribe(token, &key),
            },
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
        // once per routing key and caller scope. A group record carries a body,
        // must stand alone in a marked batch, and is matched to no command.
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
                    Ok(view) if view.body.is_some() => {
                        if !b.marked || b.header.count != 1 {
                            protocol.broke(
                                ClusterRule::Engine(Rule::Invented),
                                format!("the group record at {p} is not alone in a marked batch"),
                            );
                        }
                    }
                    Ok(view) => {
                        if b.marked {
                            protocol.broke(
                                ClusterRule::Engine(Rule::Invented),
                                format!(
                                    "the marked batch at {p} holds a record with no group body"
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
                        }
                    }
                }
            }
        }

        // Every command acknowledged is in the log where it was told.
        for t in &self.told {
            self.counts.records += 1;
            let rule = if t.duplicate {
                Rule::Duplicate
            } else {
                Rule::Lost
            };
            match at(t.position) {
                // One that writes no record is acknowledged where it was
                // decided, which may be before the first record.
                _ if !t.owns && t.position <= end => {}
                None => protocol.broke(
                    ClusterRule::Engine(Rule::Lost),
                    format!(
                        "command {} was acknowledged at {}, past the end of the log at {end}",
                        t.token, t.position
                    ),
                ),
                Some(record) if !is_record_of(record, &t.key, t.idem, &t.scope, &t.reply) => {
                    protocol.broke(
                        ClusterRule::Engine(rule),
                        format!(
                            "command {} was acknowledged at {}, which holds another record",
                            t.token, t.position
                        ),
                    )
                }
                Some(_) => {}
            }
        }

        // Every item is one its record published at (position, fact), and every
        // follower got every item for its account from where it first
        // subscribed to the last item it got, across every failover.
        let app = self.app.clone();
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
            let mut items = Vec::new();
            for (idx, bytes) in view.facts().enumerate() {
                let Some(fact_id) = u32::try_from(idx).ok().and_then(MarkFact::try_index) else {
                    break;
                };
                let Ok(fact) = app.decode_fact(bytes) else {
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

        // A query sees every command acknowledged before it was asked.
        let mut acked: Vec<(u64, Lsn)> =
            self.told.iter().map(|t| (t.answered, t.position)).collect();
        acked.sort_unstable();
        let mut highest = Vec::with_capacity(acked.len());
        let mut top = Lsn::ZERO;
        for &(_, p) in &acked {
            top = top.max(p);
            highest.push(top);
        }
        for q in &self.answered {
            let before = acked.partition_point(|&(seq, _)| seq < q.invoked);
            if before > 0 && highest[before - 1] > q.position {
                protocol.broke(
                    ClusterRule::Linearizable,
                    format!(
                        "query {} was answered as of {}, and a command at {} had been acknowledged before it was asked",
                        q.token,
                        q.position,
                        highest[before - 1]
                    ),
                );
            }
        }

        self.replay(&records, protocol);
    }

    /// Replays the settled log, comparing each copy of the partition and
    /// each query's answer with the state at its position.
    fn replay(&mut self, records: &[&[u8]], protocol: &mut History) {
        enum Want {
            Copy(usize),
            Query(usize),
        }
        let mut wants: Vec<(Lsn, Want)> = (0..self.copies.len())
            .map(|k| (self.copies[k].at, Want::Copy(k)))
            .chain((0..self.answered.len()).map(|k| (self.answered[k].position, Want::Query(k))))
            .collect();
        wants.sort_by_key(|(at, _)| *at);
        let end = Lsn(records.len() as u64);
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
                }
            }
        }
        for (at, want) in &wants[next..] {
            let (rule, what) = match want {
                Want::Copy(k) => (self.copies[*k].rule, self.copies[*k].what.clone()),
                Want::Query(k) => (Rule::Answers, format!("query {}", self.answered[*k].token)),
            };
            protocol.broke(
                ClusterRule::Engine(rule),
                format!("{what} rests on position {at}, past the end of the settled log at {end}"),
            );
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
            let mut items = Vec::new();
            for (idx, bytes) in view.facts().enumerate() {
                let Some(fact_id) = u32::try_from(idx).ok().and_then(MarkFact::try_index) else {
                    break;
                };
                let Ok(fact) = self.app.decode_fact(bytes) else {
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
