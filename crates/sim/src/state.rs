//! The partition's tables in the simulator: the oracle of the same facts
//! whatever was in memory, and the driver of the engine's versions and
//! loads, with misses made by the seed (world W0).
//!
//! # The oracle
//!
//! Beside a partition whose application declares tables, the world keeps a
//! reference: a copy of the kernel's state and the tables in plain maps
//! ([`MapStore`]), built by applying each record of the log as it becomes
//! durable. For every record whose command the world asked for, the hook and
//! `decide` are run again on the reference as it stood just before the
//! record, with the record's time and position, on the command as it
//! arrived; its facts and its reply must be the record's, byte for byte. The
//! hook is run twice there for every command, and the second run counts, so
//! a hook that keeps state that changes what it returns disagrees with the
//! record. A timer's record is run again from the timer the reference holds
//! under its id, without the hook, as the engine runs it. A rejection is
//! checked the same way when nothing was decided between the request and
//! its answer, so the state it saw is known. When the engine is quiet, each
//! entry its table holds for a key the records wrote since the last look,
//! and a sample of the rest, equals the reference.
//!
//! What the oracle finds is a violation of [`Rule::Diverged`] whose detail
//! starts with `the oracle:`.
//!
//! # The driver
//!
//! The replica is the standby: it applies the log through the store its
//! copy holds and publishes versions. The driver hands the engine the
//! newest version, runs the loads the engine asks for against the newest
//! version it holds, and answers the engine's want of a copy after a
//! broken limit, each at a step the seed chooses (all of them when the world
//! settles). At moments the seed chooses it empties the engine's table when
//! everything in it is in the version it holds, so that every key misses
//! again.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Debug;
use std::sync::Arc;

use zr_base::Rng;
use zr_core::record::RecordView;
use zr_core::{
    App, CodecCtx, DecideCtx, Hooks, IdemKey, LogReader, Lsn, PartitionId, Position, StateVersion,
    StateWrite, TableId, TableKind, TableSpec, Timestamp,
};
use zr_engine::{Core, Engine, LoadJob, Outcome, Replica};
use zr_testkit::state::MapStore;

use crate::history::Rule;

/// How many keys of the reference a quiet look samples, besides those
/// written since the last.
const SAMPLE: usize = 32;

/// What a run on the reference gives: the reply and the facts, or the
/// rejection.
type Ran<A> = Result<(<A as App>::Reply, Vec<<A as App>::Fact>), <A as App>::Rejection>;

/// What the oracle has checked so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OracleStats {
    /// Records applied to the reference.
    pub records: u64,
    /// Records whose command was run again and agreed.
    pub commands: u64,
    /// Records of timers run again.
    pub timers: u64,
    /// Rejections run again.
    pub rejections: u64,
    /// Records the world asked for nothing of: applied, not run again.
    pub unmatched: u64,
    /// Entries of the engine's table compared with the reference.
    pub entries: u64,
    /// Times the engine's table was compared.
    pub looks: u64,
    /// Times the reference was built again from the start of the log,
    /// after a crash took records it had applied.
    pub rebuilt: u64,
    /// Disagreements found.
    pub found: u64,
}

/// A command as it arrived, with or without an idempotency key.
struct Asked<C> {
    key: Vec<u8>,
    idem: Option<IdemKey>,
    command: C,
    /// What the engine had given out when it was asked.
    gate: Lsn,
    /// Assigned position observed at submission (used to distinguish records
    /// written by an unkeyed command from 0-fact no-record accepts).
    before: Lsn,
}

/// The writer the reference is built with: the maps, and a note of every
/// key written, for the next look at the engine's table.
struct Noting<'a> {
    store: &'a mut MapStore,
    touched: &'a mut BTreeSet<(TableId, Vec<u8>)>,
}

impl StateWrite for Noting<'_> {
    fn put(&mut self, table: TableId, key: &[u8], value: &[u8]) {
        self.touched.insert((table, key.to_vec()));
        self.store.put(table, key, value);
    }

    fn delete(&mut self, table: TableId, key: &[u8]) {
        self.touched.insert((table, key.to_vec()));
        self.store.delete(table, key);
    }

    fn delete_range(&mut self, table: TableId, from: &[u8], to: &[u8]) {
        // The keys held there go; the look then finds them absent.
        let gone: Vec<Vec<u8>> = self
            .store
            .records(table)
            .map(|(k, _)| k)
            .chain(self.store.counters(table).map(|(k, _)| k))
            .filter(|k| *k >= from && *k < to)
            .map(<[u8]>::to_vec)
            .collect();
        for k in gone {
            self.touched.insert((table, k));
        }
        self.touched.insert((table, from.to_vec()));
        self.store.delete_range(table, from, to);
    }

    fn add(&mut self, table: TableId, key: &[u8], lanes: &[i128]) {
        self.touched.insert((table, key.to_vec()));
        self.store.add(table, key, lanes);
    }

    fn named(&self, table: TableId, key: &[u8]) -> Option<&[u8]> {
        self.store.named(table, key)
    }

    fn boundary(&mut self) {}
}

/// The reference beside a partition with tables, and what it checks.
pub(crate) struct Oracle<A: App, H: Hooks<A>> {
    app: Arc<A>,
    partition: PartitionId,
    idem: (usize, usize),
    hooks: H,
    core: Core<A>,
    store: MapStore,
    reader: Option<Box<dyn LogReader>>,
    /// The last position applied to the reference.
    at: Lsn,
    asked: HashMap<u64, Asked<A::Command>>,
    /// Commands accepted (with or without a record), by reported position.
    decided: BTreeMap<Lsn, Vec<(u64, Vec<u8>)>>,
    /// Rejections to run again once the reference reaches their gate.
    rejected: BTreeMap<Lsn, Vec<(u64, String)>>,
    touched: BTreeSet<(TableId, Vec<u8>)>,
    stats: OracleStats,
    /// What was found and not yet handed to the world's history.
    found: Vec<String>,
}

impl<A: App, H: Hooks<A>> Oracle<A, H>
where
    A::Command: Clone,
    A::Rejection: Debug,
{
    /// An oracle for `app`, whose hook is `hooks`, a hook of its own.
    pub(crate) fn new(
        app: Arc<A>,
        partition: PartitionId,
        idem: (usize, usize),
        hooks: H,
    ) -> Oracle<A, H> {
        let core = Core::new(app.clone(), partition, idem.0, idem.1);
        let store = MapStore::new(app.tables());
        Oracle {
            app,
            partition,
            idem,
            hooks,
            core,
            store,
            reader: None,
            at: Lsn::ZERO,
            asked: HashMap::new(),
            decided: BTreeMap::new(),
            rejected: BTreeMap::new(),
            touched: BTreeSet::new(),
            stats: OracleStats::default(),
            found: Vec::new(),
        }
    }

    /// The reference and the position it stands at.
    pub(crate) fn reference(&self) -> (Lsn, &MapStore) {
        (self.at, &self.store)
    }

    pub(crate) fn stats(&self) -> OracleStats {
        self.stats
    }

    /// Takes what was found since the last call.
    pub(crate) fn take_found(&mut self) -> Vec<(Rule, String)> {
        self.found
            .drain(..)
            .map(|detail| (Rule::Diverged, format!("the oracle: {detail}")))
            .collect()
    }

    fn find(&mut self, detail: String) {
        self.stats.found += 1;
        self.found.push(detail);
    }

    /// After a recovery: reads the log with `reader` from now on. If the log
    /// now ends before the reference, a crash took records it had applied,
    /// and the reference is built again from the start of the log.
    pub(crate) fn opened(&mut self, reader: Box<dyn LogReader>) {
        let last = reader.last();
        self.reader = Some(reader);
        // Nothing asked before is answered by the new engine.
        self.asked.clear();
        self.rejected.clear();
        self.decided.retain(|lsn, _| *lsn <= last);
        if self.at > last {
            self.stats.rebuilt += 1;
            let (entries, bytes) = self.idem;
            self.core = Core::new(self.app.clone(), self.partition, entries, bytes);
            self.store = MapStore::new(self.app.tables());
            self.at = Lsn::ZERO;
            self.touched.clear();
        }
    }

    pub(crate) fn closed(&mut self) {
        self.reader = None;
    }

    /// A command offered to the engine with `token` (keyed or unkeyed), when
    /// the engine had given out positions up to `gate`.
    pub(crate) fn asked(
        &mut self,
        token: u64,
        key: &[u8],
        idem: Option<IdemKey>,
        command: &A::Command,
        gate: Lsn,
    ) {
        self.asked.insert(
            token,
            Asked {
                key: key.to_vec(),
                idem,
                command: command.clone(),
                gate,
                before: gate,
            },
        );
    }

    /// An outcome the engine released, when it had given out positions up
    /// to `assigned`.
    pub(crate) fn released(&mut self, token: u64, outcome: &Outcome<A>, assigned: Lsn) {
        if !outcome.is_answer() {
            return;
        }
        let Some(asked) = self.asked.remove(&token) else {
            return;
        };
        match outcome {
            Outcome::Accepted {
                position,
                reply,
                duplicate: false,
            } => {
                let codec_ctx = CodecCtx::new(self.partition, &asked.key, *position);
                let mut reply_bytes = Vec::new();
                self.app.encode_reply(reply, &codec_ctx, &mut reply_bytes);
                self.decided
                    .entry(position.lsn)
                    .or_default()
                    .push((token, reply_bytes));
                self.asked.insert(token, asked);
            }
            Outcome::Rejected(rejection) if assigned == asked.gate => {
                let gate = asked.gate;
                self.rejected
                    .entry(gate)
                    .or_default()
                    .push((token, format!("{rejection:?}")));
                self.asked.insert(token, asked);
            }
            _ => {}
        }
    }

    /// Applies to the reference every record up to `durable`, checking each
    /// against its command. If the log no longer holds the next record, the
    /// oracle stops: a world with an oracle keeps its log.
    pub(crate) fn advance(&mut self, durable: Lsn) {
        let Some(mut reader) = self.reader.take() else {
            return;
        };
        self.check_no_record_accepts();
        self.check_rejections();
        while self.at < durable {
            let from = self.at.next();
            let mut records: Vec<(Lsn, Vec<u8>)> = Vec::new();
            let read = reader.read(from, 256, &mut |lsn, payload| {
                if lsn <= durable {
                    records.push((lsn, payload.to_vec()));
                }
                Ok(())
            });
            if let Err(e) = read {
                self.find(format!("the log could not be read from {from}: {e}"));
                return;
            }
            if records.is_empty() {
                break;
            }
            for (lsn, payload) in records {
                if lsn != self.at.next() {
                    break;
                }
                self.record(lsn, &payload);
                self.check_no_record_accepts();
                self.check_rejections();
            }
        }
        self.reader = Some(reader);
    }

    /// Checks the record at `lsn` and applies it to the reference.
    fn record(&mut self, lsn: Lsn, payload: &[u8]) {
        let (_, view) = match zr_wal::parse_enveloped_record_view(payload) {
            Ok(view) => view,
            Err(e) => {
                self.find(format!("the record at {lsn} does not parse: {e}"));
                self.at = lsn;
                return;
            }
        };
        let entries = self.decided.remove(&lsn).unwrap_or_default();
        let mut keyed = Vec::new();
        let mut unkeyed = Vec::new();
        for (tok, reply_bytes) in entries {
            if self.asked.get(&tok).is_some_and(|a| a.idem.is_some()) {
                keyed.push((tok, reply_bytes));
            } else {
                unkeyed.push((tok, reply_bytes));
            }
        }
        if !keyed.is_empty() {
            let (token, reply_bytes) = keyed.remove(0);
            for (extra, _) in keyed {
                self.asked.remove(&extra);
                self.find(format!(
                    "multiple keyed commands were accepted at record {lsn} (extra token {extra})"
                ));
            }
            if let Some(asked) = self.asked.remove(&token) {
                if view.idem == asked.idem && asked.key == view.key {
                    self.rerun(lsn, &view, asked, &reply_bytes);
                } else {
                    self.find(format!(
                        "the command accepted at {lsn} is not the one its record holds"
                    ));
                }
            }
        } else if let Some(id) = view.timer {
            self.rerun_timer(lsn, &view, id);
        } else if view.idem.is_none() && !unkeyed.is_empty() {
            let mut matched_idx = None;
            let mut first_candidate = None;
            for (idx, (tok, reply_bytes)) in unkeyed.iter().enumerate() {
                let Some((asked_key, asked_cmd, asked_before)) = self
                    .asked
                    .get(tok)
                    .map(|a| (a.key.clone(), a.command.clone(), a.before))
                else {
                    continue;
                };
                if asked_key != view.key {
                    continue;
                }
                if first_candidate.is_none() {
                    first_candidate = Some(idx);
                }
                let ran = self.run(lsn, view.at, &asked_key, &asked_cmd, true);
                if self.matches_record(lsn, &view, reply_bytes, &ran) {
                    matched_idx = Some((idx, asked_before));
                    if asked_before < lsn {
                        break;
                    }
                }
            }
            if let Some((idx, _)) = matched_idx {
                let (tok, _) = unkeyed.remove(idx);
                self.asked.remove(&tok);
                self.stats.commands += 1;
            } else if let Some(idx) = first_candidate
                && self
                    .asked
                    .get(&unkeyed[idx].0)
                    .is_some_and(|a| a.before < lsn)
            {
                let (tok, reply_bytes) = unkeyed.remove(idx);
                if let Some(asked) = self.asked.remove(&tok) {
                    self.rerun(lsn, &view, asked, &reply_bytes);
                }
            } else {
                self.stats.unmatched += 1;
            }
        } else {
            self.stats.unmatched += 1;
        }
        if !unkeyed.is_empty() {
            self.decided.entry(lsn).or_default().extend(unkeyed);
        }
        let mut writer = Noting {
            store: &mut self.store,
            touched: &mut self.touched,
        };
        if let Err(e) = self.core.apply_record_to(lsn, payload, &mut writer) {
            self.find(format!(
                "the record at {lsn} does not apply to the reference: {e}"
            ));
        }
        self.stats.records += 1;
        self.at = lsn;
    }

    fn matches_record(
        &self,
        lsn: Lsn,
        view: &RecordView<'_>,
        expected_reply: &[u8],
        ran: &Ran<A>,
    ) -> bool {
        let Ok((reply, facts)) = ran else {
            return false;
        };
        let codec_ctx = CodecCtx::new(
            self.partition,
            view.key,
            Position {
                partition: self.partition,
                lsn,
            },
        );
        let mut bytes = Vec::new();
        self.app.encode_reply(reply, &codec_ctx, &mut bytes);
        if view.idem.is_some() {
            if bytes != view.reply {
                return false;
            }
        } else if bytes != expected_reply {
            return false;
        }
        let held: Vec<&[u8]> = view.facts().collect();
        if held.len() != facts.len() {
            return false;
        }
        let fact_count = facts.len() as u32;
        for (idx, (fact, held)) in facts.iter().zip(&held).enumerate() {
            bytes.clear();
            let fact_ctx = codec_ctx.with_fact_position(idx as u32, fact_count);
            self.app.encode_fact(fact, &fact_ctx, &mut bytes);
            if bytes.as_slice() != *held {
                return false;
            }
        }
        true
    }

    /// Runs the hook twice and `decide` once on the reference, for the
    /// command as it arrived, as the record at `lsn`.
    fn run(
        &mut self,
        lsn: Lsn,
        at: Timestamp,
        key: &[u8],
        command: &A::Command,
        hook: bool,
    ) -> Ran<A> {
        let ctx = DecideCtx::new(at, self.partition, lsn, key, b"", b"").with_store(&self.store);
        let mut replaced = None;
        if hook {
            // Twice: what a hook keeps between runs must not change what it
            // returns, since the engine runs it once for every run of a
            // command, and a command runs again after every miss.
            let _ = self.hooks.before_decide(command, &ctx);
            replaced = self.hooks.before_decide(command, &ctx)?;
        }
        let command = replaced.as_ref().unwrap_or(command);
        let mut facts = Vec::new();
        let reply = self
            .app
            .decide(self.core.state(), command, &ctx, &mut facts)?;
        Ok((reply, facts))
    }

    /// Compares a run on the reference with the record at `lsn`: its facts,
    /// and its reply when the record keeps one (a command with an
    /// idempotency key).
    fn compare(
        &mut self,
        lsn: Lsn,
        view: &RecordView<'_>,
        what: &str,
        expected_reply: Option<&[u8]>,
        ran: Ran<A>,
    ) -> bool {
        match ran {
            Ok((reply, facts)) => {
                let codec_ctx = CodecCtx::new(
                    self.partition,
                    view.key,
                    Position {
                        partition: self.partition,
                        lsn,
                    },
                );
                let mut bytes = Vec::new();
                self.app.encode_reply(&reply, &codec_ctx, &mut bytes);
                if view.idem.is_some() && bytes != view.reply {
                    self.find(format!(
                        "{what} at {lsn}, run again on the reference, replies otherwise than its record"
                    ));
                    return false;
                }
                if let Some(want_reply) = expected_reply
                    && bytes != want_reply
                {
                    self.find(format!(
                        "{what} at {lsn}, run again on the reference, replies otherwise than released"
                    ));
                    return false;
                }
                let held: Vec<&[u8]> = view.facts().collect();
                let mut same = held.len() == facts.len();
                let fact_count = facts.len() as u32;
                for (idx, (fact, held)) in facts.iter().zip(&held).enumerate() {
                    bytes.clear();
                    let fact_ctx = codec_ctx.with_fact_position(idx as u32, fact_count);
                    self.app.encode_fact(fact, &fact_ctx, &mut bytes);
                    same &= bytes.as_slice() == *held;
                }
                if !same {
                    self.find(format!(
                        "{what} at {lsn}, run again on the reference, makes other facts than its record: {} against {}",
                        facts.len(),
                        held.len()
                    ));
                }
                same
            }
            Err(rejection) => {
                self.find(format!(
                    "{what} at {lsn} is rejected when run again on the reference ({rejection:?}), and its record holds {} fact(s)",
                    view.facts().count()
                ));
                false
            }
        }
    }

    fn rerun(
        &mut self,
        lsn: Lsn,
        view: &RecordView<'_>,
        asked: Asked<A::Command>,
        reply_bytes: &[u8],
    ) {
        let ran = self.run(lsn, view.at, &asked.key, &asked.command, true);
        if self.compare(lsn, view, "the command", Some(reply_bytes), ran) {
            self.stats.commands += 1;
        }
    }

    fn rerun_timer(&mut self, lsn: Lsn, view: &RecordView<'_>, id: u64) {
        let Some(timer) = self.core.timer(id).cloned() else {
            self.find(format!(
                "the record at {lsn} is of timer {id}, which the reference does not hold"
            ));
            return;
        };
        // A timer whose record could not hold its key is recorded bare.
        if timer.key != view.key && !view.key.is_empty() {
            self.find(format!(
                "the record at {lsn} is of timer {id} under another key than the reference's timer"
            ));
            return;
        }
        self.stats.timers += 1;
        match self.app.on_timer(self.core.state(), &timer) {
            None => {
                if view.facts().count() != 0 {
                    self.find(format!(
                        "the record at {lsn} of timer {id} holds facts, and the reference's timer gives no command"
                    ));
                }
            }
            Some(command) => {
                let ran = self.run(lsn, view.at, &timer.key, &command, false);
                // A timer's command rejected, or dropped at a bound, leaves
                // a bare record.
                if ran.is_ok() || view.facts().count() != 0 {
                    self.compare(lsn, view, "the timer's command", None, ran);
                }
            }
        }
    }

    /// Checks accepted commands left in `decided` at or below `self.at`:
    /// keyed commands or unkeyed commands that produce facts must never be
    /// accepted without a matching record.
    fn check_no_record_accepts(&mut self) {
        let due: Vec<Lsn> = self.decided.range(..=self.at).map(|(&l, _)| l).collect();
        for lsn in due {
            let Some(list) = self.decided.remove(&lsn) else {
                continue;
            };
            for (token, reply_bytes) in list {
                let Some(asked) = self.asked.remove(&token) else {
                    continue;
                };
                if asked.idem.is_some() {
                    self.find(format!(
                        "keyed command {token} accepted at {lsn} has no matching record"
                    ));
                    continue;
                }
                if lsn < self.at {
                    self.find(format!(
                        "unkeyed command {token} accepted at {lsn} had no matching record before reference advanced to {}",
                        self.at
                    ));
                    continue;
                }
                match self.run(
                    lsn.next(),
                    self.core_time(),
                    &asked.key,
                    &asked.command,
                    true,
                ) {
                    Ok((reply, want_facts)) => {
                        if !want_facts.is_empty() {
                            self.find(format!(
                                "unkeyed command {token} accepted without a record at {lsn} produces {} fact(s) on the reference",
                                want_facts.len()
                            ));
                            continue;
                        }
                        let codec_ctx = CodecCtx::new(
                            self.partition,
                            &asked.key,
                            Position {
                                partition: self.partition,
                                lsn,
                            },
                        );
                        let mut got = Vec::new();
                        self.app.encode_reply(&reply, &codec_ctx, &mut got);
                        if got != reply_bytes {
                            self.find(format!(
                                "unkeyed command {token} accepted without a record at {lsn} replies otherwise on the reference"
                            ));
                        } else {
                            self.stats.commands += 1;
                        }
                    }
                    Err(rejection) => {
                        self.find(format!(
                            "unkeyed command {token} accepted without a record at {lsn} is rejected on the reference ({rejection:?})"
                        ));
                    }
                }
            }
        }
    }

    /// Runs again the rejections whose gate the reference has reached.
    fn check_rejections(&mut self) {
        let Some(list) = self.rejected.remove(&self.at) else {
            return;
        };
        for (token, said) in list {
            let Some(asked) = self.asked.remove(&token) else {
                continue;
            };
            self.stats.rejections += 1;
            let lsn = self.at.next();
            match self.run(lsn, self.core_time(), &asked.key, &asked.command, true) {
                Err(rejection) => {
                    let again = format!("{rejection:?}");
                    if again != said {
                        self.find(format!(
                            "a command rejected with {said} at {} is rejected with {again} on the reference",
                            self.at
                        ));
                    }
                }
                Ok(_) => self.find(format!(
                    "a command rejected with {said} at {} is accepted on the reference",
                    self.at
                )),
            }
        }
    }

    /// The time a rejection is run again at: a rejection's time is not
    /// recorded, so the check holds only for decisions that do not read
    /// the clock.
    fn core_time(&self) -> Timestamp {
        Timestamp(0)
    }

    /// Compares the engine's table with the reference, when the engine is
    /// at the reference's position: every entry it holds for a key the
    /// records wrote since the last look, and for a sample of the others.
    pub(crate) fn look(&mut self, engine: &Engine<A, u64, H>, rng: &mut Rng) {
        if engine.assigned() != self.at {
            return;
        }
        self.check_no_record_accepts();
        self.stats.looks += 1;
        let mut keys: BTreeSet<(TableId, Vec<u8>)> = std::mem::take(&mut self.touched);
        keys.extend(engine.table_keys());
        let specs: Vec<TableSpec> = self.store.specs().cloned().collect();
        let mut all: Vec<(TableId, &[u8])> = Vec::new();
        for spec in &specs {
            all.extend(self.store.records(spec.id).map(|(k, _)| (spec.id, k)));
            all.extend(self.store.counters(spec.id).map(|(k, _)| (spec.id, k)));
        }
        if !all.is_empty() {
            for _ in 0..SAMPLE {
                let (table, key) = all[rng.below(all.len() as u64) as usize];
                keys.insert((table, key.to_vec()));
            }
        }
        let mut found = Vec::new();
        for (table, key) in keys {
            let Some(spec) = specs.iter().find(|s| s.id == table) else {
                continue;
            };
            let at = self.at;
            match spec.kind {
                TableKind::Records => {
                    let Some(held) = engine.table_get(table, &key) else {
                        continue;
                    };
                    self.stats.entries += 1;
                    let want = self.store.value(table, &key);
                    if held != want {
                        found.push(format!(
                            "the engine's table holds {held:?} under {key:?} of table {table} at {at}, and the reference {want:?}"
                        ));
                    }
                }
                TableKind::Counters { lanes } => {
                    let mut held = [0i128; 4];
                    let held = &mut held[..usize::from(lanes)];
                    let Some(exists) = engine.table_count(table, &key, held) else {
                        continue;
                    };
                    self.stats.entries += 1;
                    let want = self.store.counter(table, &key);
                    if exists != want.is_some() || want.is_some_and(|w| w != &held[..]) {
                        found.push(format!(
                            "the engine's table holds the counter {held:?} (present: {exists}) under {key:?} of table {table} at {at}, and the reference {want:?}"
                        ));
                    }
                }
                // A kind this check does not know is not compared.
                _ => {}
            }
        }
        for detail in found {
            self.find(detail);
        }
    }
}

/// What the driver has done.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DriverStats {
    /// Versions handed to the engine.
    pub versions: u64,
    /// Loads run.
    pub loads: u64,
    /// Copies given after a broken limit.
    pub copies: u64,
    /// Times the engine's table was emptied by the seed.
    pub forgotten: u64,
}

/// Hands the engine what the runtime's threads hand it: versions from the
/// standby, loads run off the partition, and copies after a breach.
pub(crate) struct Driver {
    /// The newest version the standby published.
    newest: Option<Arc<dyn StateVersion>>,
    /// Whether `newest` has been handed to the engine.
    given: bool,
    jobs: Vec<LoadJob>,
    /// Whether the seed may empty the engine's table.
    forget: bool,
    stats: DriverStats,
}

impl Driver {
    pub(crate) fn new() -> Driver {
        Driver {
            newest: None,
            given: true,
            jobs: Vec::new(),
            forget: true,
            stats: DriverStats::default(),
        }
    }

    pub(crate) fn set_forget(&mut self, forget: bool) {
        self.forget = forget;
    }

    pub(crate) fn stats(&self) -> DriverStats {
        self.stats
    }

    /// After a recovery: what was held belonged to the engine before.
    pub(crate) fn reset(&mut self) {
        self.newest = None;
        self.given = true;
        self.jobs.clear();
    }

    /// Takes what the standby published.
    pub(crate) fn followed<A: App>(&mut self, replica: &Replica<A>) {
        if let Some(version) = replica.core().publish_tables() {
            self.newest = Some(version);
            self.given = false;
        }
    }

    /// Whether the driver holds nothing the engine waits for.
    pub(crate) fn is_quiet<A: App, H: Hooks<A>>(&self, engine: &Engine<A, u64, H>) -> bool {
        self.given && self.jobs.is_empty() && engine.wants_state().is_none()
    }

    /// One step: hands over, runs and answers what the seed chooses, or
    /// everything with `all`.
    pub(crate) fn step<A: App, H: Hooks<A>>(
        &mut self,
        engine: &mut Engine<A, u64, H>,
        replica: Option<&Replica<A>>,
        rng: &mut Rng,
        all: bool,
    ) {
        // What the engine let go of is dropped here, off its turn, as the
        // runtime's follower thread does.
        drop(engine.retired());
        if !self.given && (all || rng.chance(1, 2)) {
            if let Some(version) = &self.newest {
                engine.take_version(Arc::clone(version));
                self.stats.versions += 1;
            }
            self.given = true;
        }
        while let Some(job) = engine.next_load() {
            self.jobs.push(job);
        }
        if let Some(version) = self.newest.clone() {
            let mut at = 0;
            while at < self.jobs.len() {
                if all || rng.chance(1, 2) {
                    let mut job = self.jobs.swap_remove(at);
                    job.run(version.as_ref());
                    engine.loaded(job);
                    self.stats.loads += 1;
                } else {
                    at += 1;
                }
            }
        }
        if let (Some(wanted), Some(replica)) = (engine.wants_state(), replica)
            && replica.core().applied() >= wanted
            && let Ok(Some(copy)) = replica.core().duplicate()
        {
            // Taking the copy published the standby's store, which does not
            // publish that version again: loads run against it from here, as
            // the runtime's loader's do.
            let version = copy.tables_version();
            if engine.rebuild(copy).is_ok() {
                self.stats.copies += 1;
                if version.is_some() {
                    self.newest = version;
                    self.given = false;
                }
            }
        }
    }

    /// After the engine's turn, which took any version handed over: empties
    /// its table as the seed chooses, which the engine does only when the
    /// version it holds has every position it gave out. That is seldom so
    /// while commands keep coming, so a step that settles the world empties
    /// it more often.
    pub(crate) fn after_turn<A: App, H: Hooks<A>>(
        &mut self,
        engine: &mut Engine<A, u64, H>,
        rng: &mut Rng,
        all: bool,
    ) {
        if self.forget
            && self.given
            && self.jobs.is_empty()
            && rng.chance(1, if all { 4 } else { 16 })
            && engine.forget()
        {
            self.stats.forgotten += 1;
        }
    }
}
