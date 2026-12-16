//! What the simulator remembers of a run, and the rules it checks with it.
//!
//! The history sees three things: every request the world makes, every
//! outcome the engine releases, and every record the engine hands to its
//! log. From those it can tell, at the moment an outcome comes out and again
//! after every recovery, whether the engine kept its promises.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::Arc;

use zr_core::{App, CodecCtx, IdemKey, LogReader, Lsn, Position, RefusalCode, hash64};
use zr_engine::{Core, EngineConfig, Outcome};

use crate::tap::{Written, lock};

/// The rule a [`Violation`] breaks.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rule {
    /// An outcome came out before the position it rests on was durable in
    /// the log. Seen at the moment of release, without waiting for a crash.
    Early,
    /// Something that was acknowledged, or that the log had reported
    /// durable, is not in the log, or is there for another command. This is
    /// the rule that needs a crash to show.
    Lost,
    /// The log holds a record that was never written at that position.
    Invented,
    /// The state after recovery is not what replaying the log gives.
    Diverged,
    /// A command sent again with its idempotency key was decided again, or
    /// came back with another position or reply, or changed the state.
    Duplicate,
    /// A request got no answer, more than one, or an answer of the wrong
    /// kind, or a subscriber was sent something it should not have been.
    Answers,
    /// A stopped engine did something other than refuse.
    Stopped,
    /// The replica's newest snapshot, or the one before it that the log is
    /// kept from, does not read back intact. Without the one before, a
    /// damaged newest snapshot leaves nothing to recover from.
    Fallback,
    /// A view does not hold what its projection makes of the log up to its
    /// checkpoint, its checkpoint went back past one it had committed, or
    /// the log no longer holds the record it needs next.
    View,
    /// A sink does not hold the log's records from the first, once each and
    /// in order, up to the last position it was delivered, or the log no
    /// longer holds the record it needs next.
    Sink,
}

/// One broken rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    /// Which rule.
    pub rule: Rule,
    /// What was seen.
    pub detail: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.rule, self.detail)
    }
}

/// What one check looked at. A check that passes having looked at nothing
/// proves nothing, so tests can assert on these.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checked {
    /// Records read from the log and compared with what was written.
    pub records: u64,
    /// Acknowledged commands found in the log.
    pub acknowledged: u64,
    /// Times the engine's state was compared with a replay of the log: one
    /// for a check that did, none for a check made while the engine held
    /// records that were not durable yet.
    pub replays: u64,
    /// Snapshots restored, brought up to date from the log and compared.
    pub snapshots: u64,
    /// Remembered commands sent again to see that they are duplicates.
    pub duplicates: u64,
    /// Views compared with what their projection makes of the log.
    pub views: u64,
    /// Sinks whose records were read back and compared with the log.
    pub sinks: u64,
}

impl Checked {
    /// Adds what another check looked at.
    pub fn absorb(&mut self, other: &Checked) {
        self.records += other.records;
        self.acknowledged += other.acknowledged;
        self.replays += other.replays;
        self.snapshots += other.snapshots;
        self.duplicates += other.duplicates;
        self.views += other.views;
        self.sinks += other.sinks;
    }
}

/// What a request asked for.
pub(crate) enum Kind<A: App> {
    Command {
        key: Vec<u8>,
        idem: Option<IdemKey>,
        command: Option<A::Command>,
    },
    Query,
    Signal,
    Subscribe(Vec<u8>),
    Unsubscribe(Vec<u8>),
}

struct Asked<A: App> {
    kind: Kind<A>,
    /// The last position the engine had given out when the request was made.
    /// Whatever the answer says rests on the log up to here at least.
    gate: Lsn,
    /// Whether the engine had stopped already.
    stopped: bool,
}

/// A command acknowledged with an idempotency key.
pub(crate) struct Known<A: App> {
    pub lsn: Lsn,
    pub reply: Vec<u8>,
    pub command: A::Command,
}

/// Where one subscription stands, as far as its subscriber has been told.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Sub {
    /// Asked for, not answered yet.
    Asked,
    /// `Subscribed` came out.
    InPlace,
    /// The request to subscribe was refused. A notice may still follow if
    /// the engine stopped before the subscription was durable.
    Refused,
    /// Removed without an answer. Items queued before that may still come.
    Dropped,
    /// Ended: by the subscriber, for lagging, or because the engine stopped.
    Gone,
}

struct Subscription {
    state: Sub,
    /// Requests to subscribe that have not been answered yet.
    pending: u32,
    /// How many of those were made before the subscription was dropped.
    /// Their answers say nothing about a subscription that still exists.
    skip: u32,
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The name of an outcome, for messages.
pub(crate) fn name<A: App>(outcome: &Outcome<A>) -> &'static str {
    match outcome {
        Outcome::Accepted { .. } => "Accepted",
        Outcome::Rejected(_) => "Rejected",
        Outcome::Answer { .. } => "Answer",
        Outcome::Signalled => "Signalled",
        Outcome::Subscribed { .. } => "Subscribed",
        Outcome::Unsubscribed => "Unsubscribed",
        Outcome::Push { .. } => "Push",
        Outcome::Lagged { .. } => "Lagged",
        Outcome::Ended { .. } => "Ended",
        Outcome::Durable { .. } => "Durable",
        Outcome::Boundaries(_) => "Boundaries",
        Outcome::ReplyErased { .. } => "ReplyErased",
        Outcome::Refused(_) => "Refused",
        _ => "Unknown",
    }
}

/// The position an outcome carries, if it carries one.
fn position<A: App>(outcome: &Outcome<A>) -> Option<Lsn> {
    match outcome {
        Outcome::Accepted { position, .. }
        | Outcome::Answer { position, .. }
        | Outcome::Lagged { position, .. }
        | Outcome::ReplyErased { position } => Some(position.lsn),
        Outcome::Subscribed { mark } => Some(mark.lsn()),
        Outcome::Push { place, .. } => Some(place.lsn()),
        _ => None,
    }
}

/// Whether `record` is the record of a command with this routing key,
/// idempotency key and stored reply.
fn is_record_of(record: &[u8], key: &[u8], idem: Option<IdemKey>, reply: &[u8]) -> bool {
    match zr_wal::parse_enveloped_record_view(record) {
        Ok((_, view)) => {
            view.key == key && view.idem == idem && (idem.is_none() || view.reply == reply)
        }
        Err(_) => false,
    }
}

pub(crate) struct History<A: App> {
    app: Arc<A>,
    cfg: EngineConfig,
    written: Written,
    /// The last position the log has reported durable.
    durable: Lsn,
    /// The highest position any released outcome carried.
    reflected: Lsn,
    /// Acknowledged commands that own a record: its position and the hash of
    /// the record as it was written.
    acks: BTreeMap<u64, u64>,
    /// Acknowledged commands by idempotency key and routing key.
    known: BTreeMap<(u128, Vec<u8>), Known<A>>,
    /// Requests waiting for their answer, by token, oldest first.
    open: BTreeMap<u64, VecDeque<Asked<A>>>,
    subs: BTreeMap<(u64, Vec<u8>), Subscription>,
    /// The next token. Every token below it was given out by the world.
    next: u64,
    /// Whether the subscribers have been looked at since the engine stopped.
    told: bool,
    /// Whether the application has tables: then a command whose data is not
    /// in memory is set aside and decided once it is loaded, at a later
    /// position than the one it was asked at.
    set_aside: bool,
    violations: Vec<Violation>,
}

impl<A: App> History<A> {
    pub(crate) fn new(app: Arc<A>, cfg: EngineConfig) -> History<A> {
        History {
            set_aside: !app.tables().is_empty(),
            app,
            cfg,
            written: Written::default(),
            durable: Lsn::ZERO,
            reflected: Lsn::ZERO,
            acks: BTreeMap::new(),
            known: BTreeMap::new(),
            open: BTreeMap::new(),
            subs: BTreeMap::new(),
            next: 1,
            told: false,
            violations: Vec::new(),
        }
    }

    pub(crate) fn written(&self) -> Written {
        self.written.clone()
    }

    pub(crate) fn violations(&self) -> &[Violation] {
        &self.violations
    }

    pub(crate) fn violate(&mut self, rule: Rule, detail: String) {
        self.violations.push(Violation { rule, detail });
    }

    /// The commands acknowledged with an idempotency key.
    pub(crate) fn known(&self) -> impl Iterator<Item = (IdemKey, &[u8], &Known<A>)> {
        self.known
            .iter()
            .map(|((idem, key), known)| (IdemKey(*idem), key.as_slice(), known))
    }

    /// A token for a request that is not followed by the history.
    pub(crate) fn token(&mut self) -> u64 {
        let token = self.next;
        self.next += 1;
        token
    }

    /// Notes a request under a new token.
    pub(crate) fn asked(&mut self, kind: Kind<A>, gate: Lsn, stopped: bool) -> u64 {
        let token = self.token();
        self.asked_as(token, kind, gate, stopped);
        token
    }

    /// Notes a request under a token given out before.
    pub(crate) fn asked_as(&mut self, token: u64, kind: Kind<A>, gate: Lsn, stopped: bool) {
        if let Kind::Subscribe(key) = &kind {
            let sub = self
                .subs
                .entry((token, key.clone()))
                .or_insert(Subscription {
                    state: Sub::Asked,
                    pending: 0,
                    skip: 0,
                });
            sub.pending += 1;
        }
        self.open.entry(token).or_default().push_back(Asked {
            kind,
            gate,
            stopped,
        });
    }

    /// Notes how far the log says it is durable.
    pub(crate) fn seen_durable(&mut self, lsn: Lsn) {
        if lsn > self.durable {
            self.durable = lsn;
        }
    }

    /// Whether the idempotency table may have forgotten a command: more were
    /// recorded than it remembers.
    pub(crate) fn forgetful(&self) -> bool {
        let written = lock(&self.written);
        let mut entries = 0usize;
        let mut bytes = 0usize;
        for record in written.iter() {
            if let Ok((_, view)) = zr_wal::parse_enveloped_record_view(record)
                && view.idem.is_some()
            {
                entries += 1;
                bytes += view.reply.len();
            }
        }
        entries > self.cfg.idem_entries || bytes > self.cfg.idem_bytes
    }

    /// Looks at one outcome as it comes out. `durable` is how far the log
    /// itself says it is durable, and `stopped` whether the engine has
    /// stopped.
    pub(crate) fn released(
        &mut self,
        token: u64,
        outcome: &Outcome<A>,
        durable: Lsn,
        stopped: bool,
    ) {
        if let Some(lsn) = position(outcome) {
            if lsn > self.reflected {
                self.reflected = lsn;
            }
            if lsn > durable {
                self.violate(
                    Rule::Early,
                    format!(
                        "{} came out for {token} at position {lsn} when the log was durable up to {durable}",
                        name(outcome)
                    ),
                );
            }
        }
        if !outcome.is_answer() {
            return self.noticed(token, outcome, stopped);
        }
        let asked = self.open.get_mut(&token).and_then(VecDeque::pop_front);
        if self.open.get(&token).is_some_and(VecDeque::is_empty) {
            self.open.remove(&token);
        }
        match asked {
            Some(asked) => self.answered(token, asked, outcome, durable),
            None if token < self.next => self.violate(
                Rule::Answers,
                format!(
                    "request {token} was answered {} when it was waiting for nothing",
                    name(outcome)
                ),
            ),
            // A request made straight on the engine, which the history
            // never saw.
            None => {}
        }
    }

    fn answered(&mut self, token: u64, asked: Asked<A>, outcome: &Outcome<A>, durable: Lsn) {
        let refusal = outcome.refusal();
        if asked.stopped && !refusal.is_some_and(|r| r.code == RefusalCode::Stopped) {
            self.violate(
                Rule::Stopped,
                format!(
                    "request {token} was made of a stopped engine and was answered {}",
                    name(outcome)
                ),
            );
        }
        // A repeat's reply rests on its first command alone, and `released`
        // holds it to that command's position. Any other answer may rest on
        // whatever was decided before it was asked for.
        let repeat = matches!(
            outcome,
            Outcome::Accepted {
                duplicate: true,
                ..
            }
        );
        if refusal.is_none() && !repeat && asked.gate > durable {
            self.violate(
                Rule::Early,
                format!(
                    "{} came out for request {token}, made at position {}, when the log was durable up to {durable}",
                    name(outcome),
                    asked.gate
                ),
            );
        }
        match (asked.kind, outcome) {
            (
                Kind::Command { key, idem, command },
                Outcome::Accepted {
                    position,
                    reply,
                    duplicate,
                },
            ) => {
                self.accepted(
                    token,
                    asked.gate,
                    key,
                    idem,
                    command,
                    position.lsn,
                    reply,
                    *duplicate,
                );
            }
            (Kind::Command { .. }, Outcome::Rejected(_))
            | (Kind::Query, Outcome::Answer { .. })
            | (Kind::Signal, Outcome::Signalled) => {}
            (Kind::Subscribe(key), Outcome::Subscribed { .. }) => {
                self.subscribe_answered(token, key, Sub::InPlace);
            }
            (Kind::Subscribe(key), Outcome::Refused(_)) => {
                self.subscribe_answered(token, key, Sub::Refused);
            }
            (Kind::Unsubscribe(key), Outcome::Unsubscribed) => {
                self.ended(token, &key);
            }
            (Kind::Unsubscribe(key), Outcome::Refused(r)) => {
                // The engine took the subscriber off its list when it was
                // asked to. A refusal because it stopped is all that
                // subscriber hears.
                if r.code == RefusalCode::Stopped {
                    self.ended(token, &key);
                }
            }
            (_, Outcome::Refused(_)) => {}
            (_, other) => self.violate(
                Rule::Answers,
                format!(
                    "request {token} was answered {}, which is no answer to it",
                    name(other)
                ),
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn accepted(
        &mut self,
        token: u64,
        gate: Lsn,
        key: Vec<u8>,
        idem: Option<IdemKey>,
        command: Option<A::Command>,
        lsn: Lsn,
        reply: &A::Reply,
        duplicate: bool,
    ) {
        // A command set aside is decided later than it was asked, at any
        // later position; one with no idempotency key may then have needed
        // no record, and is accepted at the position it was decided at. Its
        // reply is the oracle's to check.
        let later = self.set_aside && lsn > gate.next();
        let maybe_none = self.set_aside && idem.is_none() && lsn > gate;
        if !duplicate && lsn != gate.next() && !later {
            // A command that needed no record is accepted at the position
            // it was decided at. That it was durable is checked by the
            // caller.
            if idem.is_some() || lsn != gate {
                self.violate(
                    Rule::Lost,
                    format!(
                        "command {token} was accepted at position {lsn}, which is neither a record of its own nor the position it was decided at ({gate})"
                    ),
                );
            }
            return;
        }
        if duplicate && idem.is_none() {
            self.violate(
                Rule::Duplicate,
                format!("command {token} carried no idempotency key and came back as a duplicate"),
            );
            return;
        }
        let mut stored = Vec::new();
        if idem.is_some() {
            let codec_ctx = CodecCtx::new(
                self.cfg.partition,
                &key,
                Position {
                    partition: self.cfg.partition,
                    lsn,
                },
            );
            self.app.encode_reply(reply, &codec_ctx, &mut stored);
        }
        // The record written at that position has to be this command's.
        let found = {
            let written = lock(&self.written);
            lsn.0
                .checked_sub(1)
                .and_then(|i| written.get(i as usize))
                .map(|record| (hash64(record), is_record_of(record, &key, idem, &stored)))
        };
        let rule = if duplicate {
            Rule::Duplicate
        } else {
            Rule::Lost
        };
        match found {
            None | Some((_, false)) if maybe_none && !duplicate => {}
            None => self.violate(
                rule,
                format!("command {token} was acknowledged at position {lsn}, where no record was written"),
            ),
            Some((_, false)) => self.violate(
                rule,
                format!(
                    "command {token} for {} was acknowledged at position {lsn}, and the record written there has another routing key, idempotency key or reply",
                    text(&key)
                ),
            ),
            Some((hash, true)) => {
                self.acks.insert(lsn.0, hash);
            }
        }
        let (Some(idem), Some(command)) = (idem, command) else {
            return;
        };
        let at = (idem.0, key);
        let same = match self.known.get(&at) {
            Some(known) => duplicate && known.lsn == lsn && known.reply == stored,
            None => {
                self.known.insert(
                    at,
                    Known {
                        lsn,
                        reply: stored,
                        command,
                    },
                );
                return;
            }
        };
        if !same {
            if !self.forgetful() {
                self.violate(
                    Rule::Duplicate,
                    format!(
                        "command {token} for {} repeated idempotency key {} and did not get the first answer back",
                        text(&at.1),
                        idem.0
                    ),
                );
            }
            self.known.insert(
                at,
                Known {
                    lsn,
                    reply: stored,
                    command,
                },
            );
        }
    }

    fn state(&self, token: u64, key: &[u8]) -> Option<Sub> {
        self.subs.get(&(token, key.to_vec())).map(|sub| sub.state)
    }

    /// A request to subscribe was answered: `to` is where that leaves the
    /// subscription.
    fn subscribe_answered(&mut self, token: u64, key: Vec<u8>, to: Sub) {
        let Some(sub) = self.subs.get_mut(&(token, key)) else {
            return;
        };
        sub.pending = sub.pending.saturating_sub(1);
        if sub.skip > 0 {
            // The subscription this answer is about was dropped since.
            sub.skip -= 1;
            return;
        }
        // A subscriber already in place stays in place when it asks again
        // and is refused.
        if to == Sub::InPlace || sub.state != Sub::InPlace {
            sub.state = to;
        }
    }

    /// The subscription is over. Returns where it stood.
    fn ended(&mut self, token: u64, key: &[u8]) -> Option<Sub> {
        let at = (token, key.to_vec());
        let sub = self.subs.get_mut(&at)?;
        let was = sub.state;
        sub.state = Sub::Gone;
        if sub.pending == 0 {
            self.subs.remove(&at);
        }
        Some(was)
    }

    /// The subscription was removed without an answer.
    pub(crate) fn dropped(&mut self, token: u64, key: &[u8]) {
        if let Some(sub) = self.subs.get_mut(&(token, key.to_vec())) {
            sub.state = Sub::Dropped;
            sub.skip = sub.pending;
        }
    }

    /// How many requests are waiting for their answer.
    pub(crate) fn unanswered(&self) -> usize {
        self.open.values().map(VecDeque::len).sum()
    }

    fn noticed(&mut self, token: u64, outcome: &Outcome<A>, stopped: bool) {
        if token >= self.next {
            return;
        }
        match outcome {
            Outcome::Push { key, .. } => {
                if !matches!(self.state(token, key), Some(Sub::InPlace | Sub::Dropped)) {
                    self.violate(
                        Rule::Answers,
                        format!(
                            "an item came out for subscriber {token} of {}, whose subscription is not in place",
                            text(key)
                        ),
                    );
                }
            }
            Outcome::Lagged { key, .. } => {
                if !matches!(self.ended(token, key), Some(Sub::InPlace | Sub::Dropped)) {
                    self.violate(
                        Rule::Answers,
                        format!(
                            "subscriber {token} of {} was told it lagged, and its subscription was not in place",
                            text(key)
                        ),
                    );
                }
            }
            Outcome::Ended { key, refusal } => {
                let was = self.ended(token, key);
                if !matches!(was, Some(Sub::InPlace | Sub::Refused | Sub::Dropped)) {
                    self.violate(
                        Rule::Answers,
                        format!(
                            "subscriber {token} of {} was told its subscription ended, and it had none left to end",
                            text(key)
                        ),
                    );
                }
                if stopped && refusal.code != RefusalCode::Stopped {
                    self.violate(
                        Rule::Stopped,
                        format!(
                            "the engine stopped and told subscriber {token} of {} something else: {:?}",
                            text(key),
                            refusal.code
                        ),
                    );
                }
            }
            _ => {}
        }
    }

    /// The engine holds no outcome: every request must have had its answer,
    /// and if the engine stopped, every subscriber must have been told.
    pub(crate) fn nothing_held(&mut self, stopped: bool) {
        let open = std::mem::take(&mut self.open);
        for token in open.keys() {
            self.violate(
                Rule::Answers,
                format!("request {token} never got an answer"),
            );
        }
        if !stopped || self.told {
            return;
        }
        self.told = true;
        let untold: Vec<(u64, Vec<u8>)> = self
            .subs
            .iter()
            .filter(|(_, sub)| sub.state == Sub::InPlace)
            .map(|(at, _)| at.clone())
            .collect();
        for (token, key) in untold {
            self.ended(token, &key);
            self.violate(
                Rule::Stopped,
                format!(
                    "the engine stopped and subscriber {token} of {} was not told",
                    text(&key)
                ),
            );
        }
    }

    /// The engine is gone. What it had not answered it never will.
    pub(crate) fn went_down(&mut self) {
        self.open.clear();
        self.subs.clear();
        self.told = false;
    }

    /// The log was opened again and ends at `last`. Returns how many written
    /// records are gone and how many survived that had not been reported
    /// durable.
    pub(crate) fn recovered(&mut self, last: Lsn) -> (u64, u64) {
        if last < self.durable {
            self.violate(
                Rule::Lost,
                format!(
                    "the log had reported position {} durable and ends at {last} after recovery",
                    self.durable
                ),
            );
        }
        let gone: Vec<u64> = self.acks.range(last.0 + 1..).map(|(lsn, _)| *lsn).collect();
        for lsn in &gone {
            self.acks.remove(lsn);
            self.violate(
                Rule::Lost,
                format!("the command acknowledged at position {lsn} is not in the log, which ends at {last}"),
            );
        }
        if self.reflected > last {
            if gone.is_empty() {
                self.violate(
                    Rule::Lost,
                    format!(
                        "an outcome was released that reflected position {}, and the log ends at {last}",
                        self.reflected
                    ),
                );
            }
            self.reflected = last;
        }
        self.known.retain(|_, known| known.lsn <= last);
        let had = {
            let mut written = lock(&self.written);
            let had = written.len() as u64;
            written.truncate(last.0 as usize);
            had
        };
        if last.0 > had {
            self.violate(
                Rule::Invented,
                format!("the log ends at {last}, and only {had} records were ever written"),
            );
        }
        let kept = last.0.saturating_sub(self.durable.0);
        self.durable = last;
        (had.saturating_sub(last.0), kept)
    }

    /// Checks the log and the state as they stand.
    ///
    /// `first` is the first position the log still holds. `engine` is the
    /// engine's copy of the partition, given only when it holds nothing
    /// beyond the durable log. `snapshots` are the ones that read back
    /// intact.
    pub(crate) fn check(
        &mut self,
        reader: &mut dyn LogReader,
        first: Lsn,
        engine: Option<&Core<A>>,
        snapshots: &[(Lsn, Vec<u8>)],
    ) -> Checked {
        let mut checked = Checked::default();
        let mut bad: Vec<(Rule, String)> = Vec::new();
        let last = reader.last();
        let shared = self.written.clone();
        let written = lock(&shared);

        // Every record the log holds is the one written at its position.
        let mut at = first;
        while at <= last {
            let mut expect = at;
            let read = reader.read(at, 1024, &mut |lsn, payload| {
                if lsn != expect {
                    bad.push((
                        Rule::Invented,
                        format!("record {lsn} came where {expect} was expected"),
                    ));
                }
                expect = lsn.next();
                match lsn.0.checked_sub(1).and_then(|i| written.get(i as usize)) {
                    Some(record) if record.as_slice() == payload => {}
                    Some(_) => bad.push((
                        Rule::Invented,
                        format!("the record at position {lsn} is not the one written there"),
                    )),
                    None => bad.push((
                        Rule::Invented,
                        format!(
                            "the log holds a record at position {lsn}, and none was written there"
                        ),
                    )),
                }
                checked.records += 1;
                Ok(())
            });
            match read {
                Ok(next) if next > at => at = next,
                Ok(_) => {
                    bad.push((
                        Rule::Lost,
                        format!(
                            "the log is durable up to {last} and gives nothing at position {at}"
                        ),
                    ));
                    break;
                }
                Err(e) => {
                    bad.push((
                        Rule::Lost,
                        format!("the log cannot be read at position {at}: {e}"),
                    ));
                    break;
                }
            }
        }

        // The log never gets shorter while it is open.
        if last < self.durable {
            bad.push((
                Rule::Lost,
                format!(
                    "the log had reported position {} durable and now ends at {last}",
                    self.durable
                ),
            ));
        }
        // Everything acknowledged is there, unchanged. What was
        // acknowledged beyond the end of the log came out early and was
        // reported then; whether it is lost shows at the next recovery.
        for (lsn, hash) in self.acks.range(..=last.0) {
            let record = lsn.checked_sub(1).and_then(|i| written.get(i as usize));
            if record.map(|r| hash64(r)) != Some(*hash) {
                bad.push((
                    Rule::Lost,
                    format!("the record of the command acknowledged at position {lsn} has changed"),
                ));
            } else {
                checked.acknowledged += 1;
            }
        }

        // The state is what the log says it is, from the start and from
        // every snapshot.
        let upto = (last.0 as usize).min(written.len());
        let (entries, bytes) = (self.cfg.idem_entries, self.cfg.idem_bytes);
        let legacy_max = self.cfg.effective_idem_legacy_max_records();
        let mut fresh = Core::new(self.app.clone(), self.cfg.partition, entries, bytes)
            .with_idem_legacy_max_records(legacy_max);
        let mut whole = true;
        for (i, record) in written[..upto].iter().enumerate() {
            let lsn = Lsn(i as u64 + 1);
            if let Err(e) = fresh.apply_record(lsn, record) {
                bad.push((
                    Rule::Diverged,
                    format!("the record at position {lsn} cannot be applied: {e}"),
                ));
                whole = false;
                break;
            }
        }
        let mut want = Vec::new();
        if whole && fresh.snapshot(&mut want) {
            let mut got = Vec::new();
            if let Some(core) = engine {
                // The engine of an application with tables holds them in its
                // table and in its standby's store, not in its core: only
                // its kernel is compared with the log's then.
                let same = if core.snapshot(&mut got) {
                    got == want
                } else {
                    let mut kernel = Vec::new();
                    core.snapshot_kernel(&mut got);
                    fresh.snapshot_kernel(&mut kernel);
                    got == kernel
                };
                checked.replays += 1;
                if !same {
                    bad.push((
                        Rule::Diverged,
                        format!(
                            "the engine's state at position {last} is not what replaying the log from the start gives"
                        ),
                    ));
                }
            }
            for (lsn, snapshot) in snapshots {
                if *lsn > last {
                    bad.push((
                        Rule::Lost,
                        format!(
                            "a snapshot was taken at position {lsn}, and the log ends at {last}"
                        ),
                    ));
                    continue;
                }
                let restored = Core::restore(
                    self.app.clone(),
                    self.cfg.partition,
                    entries,
                    bytes,
                    *lsn,
                    snapshot,
                );
                let mut core = match restored {
                    Ok(core) => core.with_idem_legacy_max_records(legacy_max),
                    Err(e) => {
                        bad.push((
                            Rule::Diverged,
                            format!("the snapshot taken at position {lsn} cannot be restored: {e}"),
                        ));
                        continue;
                    }
                };
                let from = (lsn.0 as usize).min(upto);
                let tail = written[from..upto].iter().enumerate();
                let applied = tail
                    .map(|(i, record)| core.apply_record(Lsn(lsn.0 + i as u64 + 1), record))
                    .collect::<Result<Vec<()>, _>>();
                core.snapshot(&mut got);
                if applied.is_err() || got != want {
                    bad.push((
                        Rule::Diverged,
                        format!(
                            "the snapshot taken at position {lsn}, brought up to position {last}, is not what replaying the log from the start gives"
                        ),
                    ));
                }
                checked.snapshots += 1;
            }
        }
        drop(written);
        for (rule, detail) in bad {
            self.violate(rule, detail);
        }
        checked
    }
}
