//! Deterministic randomized simulator oracle tests for subscription admission
//! and termination under real WAL segments and simulated disk latency:
//!
//! 1. A member removed while subscribing concurrently receives zero items
//!    decided after its removal — live or via WAL catch-up — including when
//!    the removal is applied after `App::admit` and before the `Subscribed`
//!    answer is released.
//! 2. Subscribers of an ended placement key receive every item published on
//!    their topic up to and including the ending record and nothing after,
//!    verified against an exact ground-truth oracle.
//!
//! `ZR_SIM_SEEDS` overrides how many seeds run per test (default 256),
//! `ZR_SIM_SEED` runs a single seed, and `ZR_SIM_SKIP` skips leading seeds.

mod common;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use bytes::Bytes;
use zr_base::Rng;
use zr_core::{
    Admit, App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Fact, Log, Lsn, Mark,
    PartitionId, PartitionRule, Place, Position, Promise, Publish, QueryCtx, Refusal, RefusalCode,
    StateRead,
};
use zr_engine::{Caller, CatchUpFollower, Delivery, Engine, EngineConfig, Outcome};
use zr_io::{Faults, SimClock, SimDisk};
use zr_wal::{Wal, WalConfig};

/// Default seed count per scenario unless `ZR_SIM_SEEDS` overrides it.
const DEFAULT_SEEDS: u64 = 256;

/// Simulated disk sync latency range (nanoseconds) so WAL appends stay in
/// flight until the test advances `SimClock`.
const DISK_LATENCY: (u64, u64) = (200_000, 1_200_000);

type TopicPair = (Vec<u8>, Vec<u8>);

#[derive(Clone, Debug)]
enum RoomFact {
    Emit(Vec<TopicPair>),
    AddMember {
        pk: Vec<u8>,
        caller: Vec<u8>,
    },
    RemoveMember {
        pk: Vec<u8>,
        caller: Vec<u8>,
        items: Vec<TopicPair>,
        detail: String,
    },
    MoveScope {
        pk: Vec<u8>,
        target: PartitionId,
        items: Vec<TopicPair>,
    },
    ClampCaller {
        pk: Vec<u8>,
        caller: Vec<u8>,
        from: Lsn,
    },
}

#[derive(Default)]
struct RoomState {
    guarded: BTreeSet<Vec<u8>>,
    members: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>,
    moved: BTreeMap<Vec<u8>, PartitionId>,
    clamps: BTreeMap<(Vec<u8>, Vec<u8>), Lsn>,
}

struct RoomApp {
    rule: PartitionRule,
}

impl RoomApp {
    fn new(rule: PartitionRule) -> RoomApp {
        RoomApp { rule }
    }

    fn pk<'a>(&self, key: &'a [u8]) -> &'a [u8] {
        self.rule.placement_key(key).unwrap_or(key)
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

fn put_pairs(out: &mut Vec<u8>, items: &[TopicPair]) {
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for (t, b) in items {
        put_bytes(out, t);
        put_bytes(out, b);
    }
}

fn take_u32(rest: &mut &[u8]) -> Result<u32, CodecError> {
    if rest.len() < 4 {
        return Err(CodecError::new("truncated u32"));
    }
    let (head, tail) = rest.split_at(4);
    *rest = tail;
    let arr: [u8; 4] = head.try_into().map_err(|_| CodecError::new("bad u32"))?;
    Ok(u32::from_le_bytes(arr))
}

fn take_u64(rest: &mut &[u8]) -> Result<u64, CodecError> {
    if rest.len() < 8 {
        return Err(CodecError::new("truncated u64"));
    }
    let (head, tail) = rest.split_at(8);
    *rest = tail;
    let arr: [u8; 8] = head.try_into().map_err(|_| CodecError::new("bad u64"))?;
    Ok(u64::from_le_bytes(arr))
}

fn take_bytes(rest: &mut &[u8]) -> Result<Vec<u8>, CodecError> {
    let len = take_u32(rest)? as usize;
    if rest.len() < len {
        return Err(CodecError::new("truncated bytes"));
    }
    let (head, tail) = rest.split_at(len);
    *rest = tail;
    Ok(head.to_vec())
}

fn take_pairs(rest: &mut &[u8]) -> Result<Vec<TopicPair>, CodecError> {
    let n = take_u32(rest)? as usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let t = take_bytes(rest)?;
        let b = take_bytes(rest)?;
        out.push((t, b));
    }
    Ok(out)
}

impl App for RoomApp {
    type Command = Vec<RoomFact>;
    type Query = ();
    type Fact = RoomFact;
    type Reply = ();
    type Answer = ();
    type Rejection = ();
    type State = RoomState;

    fn init(&self, _partition: PartitionId) -> RoomState {
        RoomState::default()
    }

    fn decide(
        &self,
        _state: &RoomState,
        command: &Self::Command,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<RoomFact>,
    ) -> Result<(), ()> {
        facts.extend(command.iter().cloned());
        Ok(())
    }

    fn apply(&self, state: &mut RoomState, fact: &RoomFact, ctx: &mut ApplyCtx<'_>) {
        match fact {
            RoomFact::Emit(_) => {}
            RoomFact::AddMember { pk, caller } => {
                state.guarded.insert(pk.clone());
                state.moved.remove(pk);
                state
                    .members
                    .entry(pk.clone())
                    .or_default()
                    .insert(caller.clone());
            }
            RoomFact::RemoveMember {
                pk, caller, detail, ..
            } => {
                state.guarded.insert(pk.clone());
                if let Some(members) = state.members.get_mut(pk) {
                    members.remove(caller);
                }
                ctx.end_subscriptions_for(
                    pk,
                    caller,
                    Refusal::new(RefusalCode::Forbidden, detail.clone()),
                );
            }
            RoomFact::MoveScope { pk, target, .. } => {
                state.moved.insert(pk.clone(), *target);
                ctx.end_subscriptions(pk, Refusal::moved(Some(*target), "scope moved"));
            }
            RoomFact::ClampCaller { pk, caller, from } => {
                state.clamps.insert((pk.clone(), caller.clone()), *from);
            }
        }
    }

    fn query(&self, _state: &RoomState, _query: &(), _ctx: &QueryCtx<'_>) {}

    fn publish(&self, _key: &[u8], fact: &RoomFact, out: &mut Publish<'_>) {
        let items = match fact {
            RoomFact::Emit(items)
            | RoomFact::RemoveMember { items, .. }
            | RoomFact::MoveScope { items, .. } => items.as_slice(),
            RoomFact::AddMember { .. } | RoomFact::ClampCaller { .. } => &[],
        };
        for (topic, body) in items {
            out.push(topic, body);
        }
    }

    fn admit(
        &self,
        state: &RoomState,
        key: &[u8],
        caller: &[u8],
        _after: Option<Lsn>,
        _store: &dyn StateRead,
    ) -> Admit {
        let pk = self.pk(key);
        if let Some(&target) = state.moved.get(pk) {
            return Admit::Refuse(Refusal::moved(Some(target), "scope moved"));
        }
        if state.guarded.contains(pk) {
            let allowed = state
                .members
                .get(pk)
                .is_some_and(|members| members.contains(caller));
            if !allowed {
                return Admit::Refuse(Refusal::new(RefusalCode::Forbidden, "not a member"));
            }
        }
        if let Some(&from) = state.clamps.get(&(pk.to_vec(), caller.to_vec())) {
            return Admit::From(from);
        }
        Admit::Yes
    }

    fn encode_fact(&self, fact: &RoomFact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match fact {
            RoomFact::Emit(items) => {
                out.push(1);
                put_pairs(out, items);
            }
            RoomFact::AddMember { pk, caller } => {
                out.push(2);
                put_bytes(out, pk);
                put_bytes(out, caller);
            }
            RoomFact::RemoveMember {
                pk,
                caller,
                items,
                detail,
            } => {
                out.push(3);
                put_bytes(out, pk);
                put_bytes(out, caller);
                put_pairs(out, items);
                put_bytes(out, detail.as_bytes());
            }
            RoomFact::MoveScope { pk, target, items } => {
                out.push(4);
                put_bytes(out, pk);
                out.extend_from_slice(&target.to_le_bytes());
                put_pairs(out, items);
            }
            RoomFact::ClampCaller { pk, caller, from } => {
                out.push(5);
                put_bytes(out, pk);
                put_bytes(out, caller);
                out.extend_from_slice(&from.0.to_le_bytes());
            }
        }
    }

    fn decode_fact(
        &self,
        mut rest: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<RoomFact>, CodecError> {
        let Some((&tag, tail)) = rest.split_first() else {
            return Err(CodecError::new("empty fact"));
        };
        rest = tail;
        let fact = match tag {
            1 => RoomFact::Emit(take_pairs(&mut rest)?),
            2 => RoomFact::AddMember {
                pk: take_bytes(&mut rest)?,
                caller: take_bytes(&mut rest)?,
            },
            3 => RoomFact::RemoveMember {
                pk: take_bytes(&mut rest)?,
                caller: take_bytes(&mut rest)?,
                items: take_pairs(&mut rest)?,
                detail: String::from_utf8(take_bytes(&mut rest)?)
                    .map_err(|_| CodecError::new("bad utf8"))?,
            },
            4 => RoomFact::MoveScope {
                pk: take_bytes(&mut rest)?,
                target: take_u32(&mut rest)?,
                items: take_pairs(&mut rest)?,
            },
            5 => RoomFact::ClampCaller {
                pk: take_bytes(&mut rest)?,
                caller: take_bytes(&mut rest)?,
                from: Lsn(take_u64(&mut rest)?),
            },
            _ => return Err(CodecError::new("unknown fact tag")),
        };
        if !rest.is_empty() {
            return Err(CodecError::new("trailing bytes"));
        }
        Ok(DecodeOutcome::Value(fact))
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    Subscribed(Lsn),
    Push {
        key: Vec<u8>,
        lsn: Lsn,
        fact: Fact,
        body: Vec<u8>,
    },
    Ended {
        key: Vec<u8>,
        code: RefusalCode,
        partition: Option<PartitionId>,
    },
    Unsubscribed,
    Refused {
        code: RefusalCode,
        partition: Option<PartitionId>,
    },
}

struct OracleSub {
    topic: Vec<u8>,
    pk: Vec<u8>,
    caller: Option<Vec<u8>>,
    active: bool,
    unsubscribed: bool,
    dropped: bool,
    refused: Option<RefusalCode>,
    expected_items: Vec<(Lsn, Fact, Vec<u8>)>,
    expected_end: Option<RefusalCode>,
    end_lsn: Option<Lsn>,
}

fn pos(lsn: u64) -> Position {
    Position {
        partition: 0,
        lsn: Lsn(lsn),
    }
}

type SimWal = (
    SimClock,
    SimDisk,
    Arc<RoomApp>,
    Engine<RoomApp, u64, ()>,
    CatchUpFollower<u64>,
);

fn open_sim_wal(seed: u64, rule: PartitionRule) -> SimWal {
    let clock = SimClock::new(1_000_000);
    let disk = SimDisk::new(seed, clock.clone());
    disk.set_faults(Faults {
        latency: DISK_LATENCY,
        ..Faults::default()
    });
    let wal_cfg = WalConfig {
        segment_size: 4096,
        ..WalConfig::default()
    };
    let wal = Wal::open(disk.dir("wal"), wal_cfg).expect("open sim wal");
    let reader = wal.reader().expect("wal reader");
    let app = Arc::new(RoomApp::new(rule));
    let cfg = EngineConfig {
        partition_rule: rule,
        max_waiting: 4096,
        max_pushes: 8192,
        max_subscriptions: 512,
        max_subscriptions_per_key: 256,
        max_catching_up: 256,
        max_parked: 512,
        ..EngineConfig::default()
    };
    let engine = Engine::open(Arc::clone(&app), (), Box::new(wal), None, cfg).expect("open engine");
    let follower = CatchUpFollower::new(vec![reader]).with_partition_rule(rule);
    (clock, disk, app, engine, follower)
}

fn drain_events(e: &mut Engine<RoomApp, u64, ()>, events: &mut HashMap<u64, Vec<Event>>) {
    while let Some((tok, outcome)) = e.next_outcome() {
        let ev = match outcome {
            Outcome::Subscribed { mark } => Event::Subscribed(mark.lsn()),
            Outcome::Push { key, place, body } => Event::Push {
                key: key.to_vec(),
                lsn: place.lsn(),
                fact: place.fact(),
                body: body.to_vec(),
            },
            Outcome::Ended { key, refusal } => Event::Ended {
                key: key.to_vec(),
                code: refusal.code,
                partition: refusal.partition,
            },
            Outcome::Unsubscribed => Event::Unsubscribed,
            Outcome::Refused(refusal) => Event::Refused {
                code: refusal.code,
                partition: refusal.partition,
            },
            _ => continue,
        };
        events.entry(tok).or_default().push(ev);
    }
}

fn drive_all(
    clock: &SimClock,
    app: &RoomApp,
    e: &mut Engine<RoomApp, u64, ()>,
    f: &mut CatchUpFollower<u64>,
    events: &mut HashMap<u64, Vec<Event>>,
) {
    for _ in 0..4_000 {
        clock.advance(DISK_LATENCY.1);
        e.tick();
        drain_events(e, events);
        while let Some(part) = e.take_catch_up() {
            f.add(part);
        }
        f.step(app, &mut |tok, key, place, body| {
            events.entry(*tok).or_default().push(Event::Push {
                key: key.to_vec(),
                lsn: place.lsn(),
                fact: place.fact(),
                body: body.to_vec(),
            });
            Delivery::Taken
        });
        while let Some((id, through, how)) = f.take_done() {
            e.caught_up(id, through, how);
        }
        drain_events(e, events);
        if e.is_idle() && e.catching_up() == 0 && f.is_empty() {
            return;
        }
    }
    panic!("sim engine and WAL catch-up follower did not drain");
}

fn collect_history(
    history: &[(Vec<u8>, Lsn, Fact, Vec<u8>)],
    topic: &[u8],
    mark: Mark,
) -> Vec<(Lsn, Fact, Vec<u8>)> {
    let ask_lsn = mark.lsn();
    let ask_fact = mark.fact();
    let mut out = Vec::new();
    for (t, lsn, fi, body) in history {
        if t != topic {
            continue;
        }
        let keep = if ask_fact.is_whole() {
            *lsn > ask_lsn
        } else {
            *lsn > ask_lsn || (*lsn == ask_lsn && *fi > ask_fact)
        };
        if keep {
            out.push((*lsn, *fi, body.clone()));
        }
    }
    out
}

fn verify_oracle(seed: u64, subs: &BTreeMap<u64, OracleSub>, events: &HashMap<u64, Vec<Event>>) {
    for (tok, sub) in subs {
        let evs = events.get(tok).map(Vec::as_slice).unwrap_or(&[]);
        if let Some(want_code) = sub.refused {
            assert_eq!(
                evs.len(),
                1,
                "seed {seed} tok {tok}: refused sub got unexpected events {evs:?}"
            );
            assert!(
                matches!(evs[0], Event::Refused { code, .. } if code == want_code),
                "seed {seed} tok {tok}: expected Refused({want_code:?}), got {evs:?}"
            );
            continue;
        }

        let mut sub_answers = 0usize;
        let mut got_items = Vec::new();
        let mut got_ended = Vec::new();
        let mut got_unsub = 0usize;
        for ev in evs {
            match ev {
                Event::Subscribed(_) => {
                    assert!(
                        got_items.is_empty() && got_ended.is_empty(),
                        "seed {seed} tok {tok}: Subscribed arrived out of order: {evs:?}"
                    );
                    sub_answers += 1;
                }
                Event::Push {
                    key,
                    lsn,
                    fact,
                    body,
                } => {
                    assert_eq!(key, &sub.topic, "seed {seed} tok {tok}: wrong topic");
                    assert!(
                        got_ended.is_empty(),
                        "seed {seed} tok {tok}: Push after Ended: {evs:?}"
                    );
                    if let Some(end_lsn) = sub.end_lsn {
                        assert!(
                            *lsn <= end_lsn,
                            "seed {seed} tok {tok}: leaked item at {lsn:?} past end {end_lsn:?}"
                        );
                    }
                    got_items.push((*lsn, *fact, body.clone()));
                }
                Event::Ended { key, code, .. } => {
                    assert_eq!(key, &sub.topic, "seed {seed} tok {tok}: wrong end topic");
                    got_ended.push(*code);
                }
                Event::Unsubscribed => {
                    got_unsub += 1;
                }
                Event::Refused { .. } => {
                    panic!("seed {seed} tok {tok}: admitted sub received Refused: {evs:?}");
                }
            }
        }
        assert_eq!(
            sub_answers, 1,
            "seed {seed} tok {tok}: admitted sub must receive Subscribed once: {evs:?}"
        );

        if sub.dropped || sub.unsubscribed {
            assert!(
                got_items.len() <= sub.expected_items.len(),
                "seed {seed} tok {tok}: received more items than oracle after unsub/drop"
            );
            assert_eq!(
                &got_items[..],
                &sub.expected_items[..got_items.len()],
                "seed {seed} tok {tok}: prefix mismatch after unsub/drop"
            );
            if sub.unsubscribed {
                assert_eq!(got_unsub, 1, "seed {seed} tok {tok}: missing Unsubscribed");
            }
            assert!(
                got_ended.len() <= 1,
                "seed {seed} tok {tok}: duplicate Ended: {evs:?}"
            );
            continue;
        }

        assert_eq!(
            got_items, sub.expected_items,
            "seed {seed} tok {tok}: exact stream mismatch"
        );
        match sub.expected_end {
            Some(code) => assert_eq!(
                got_ended,
                vec![code],
                "seed {seed} tok {tok}: expected Ended({code:?}), got {evs:?}"
            ),
            None => assert!(
                got_ended.is_empty(),
                "seed {seed} tok {tok}: unexpected Ended: {evs:?}"
            ),
        }
    }
}

/// Runs one randomized seed over real WAL segments on `SimDisk` and returns
/// `(in_flight_removal_races, scope_ends, catch_ups)`.
fn run_randomized_seed(seed: u64) -> (u64, u64, u64) {
    let mut rng = Rng::new(seed ^ 0x51A7_2907);
    let prefix_mode = seed.is_multiple_of(2);
    let rule = if prefix_mode {
        PartitionRule::prefix(b':', 1).unwrap()
    } else {
        PartitionRule::WholeKey
    };
    let (clock, _disk, app, mut e, mut f) = open_sim_wal(seed, rule);

    let topics: Vec<(&[u8], &[u8])> = if prefix_mode {
        vec![
            (b"r0:a", b"r0"),
            (b"r0:b", b"r0"),
            (b"r1:a", b"r1"),
            (b"r1:b", b"r1"),
        ]
    } else {
        vec![(b"r0", b"r0"), (b"r1", b"r1")]
    };
    let callers: [&[u8]; 3] = [b"alice", b"bob", b"carol"];

    let mut assigned = 0u64;
    let mut next_tok = 1u64;
    let mut msg_seq = 0u64;
    let mut history: Vec<(Vec<u8>, Lsn, Fact, Vec<u8>)> = Vec::new();
    let mut fact_counts: HashMap<u64, u32> = HashMap::new();
    let mut guarded: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut members: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>> = BTreeMap::new();
    let mut moved: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut subs: BTreeMap<u64, OracleSub> = BTreeMap::new();
    let mut live_tokens: Vec<u64> = Vec::new();
    let mut events: HashMap<u64, Vec<Event>> = HashMap::new();

    let mut in_flight_races = 0u64;
    let mut scope_ends = 0u64;
    let mut catch_ups = 0u64;

    // Seed initial membership so every room begins with active members.
    for pk in [b"r0".as_slice(), b"r1".as_slice()] {
        for caller in [b"alice".as_slice(), b"bob".as_slice()] {
            assigned += 1;
            fact_counts.insert(assigned, 1);
            guarded.insert(pk.to_vec());
            members
                .entry(pk.to_vec())
                .or_default()
                .insert(caller.to_vec());
            let tok = next_tok;
            next_tok += 1;
            e.command(
                tok,
                &Caller::key(pk),
                None,
                vec![RoomFact::AddMember {
                    pk: pk.to_vec(),
                    caller: caller.to_vec(),
                }],
            );
        }
    }
    // Kick WAL append in flight without completing its sync yet.
    e.tick();
    drain_events(&mut e, &mut events);

    for step in 0..64u32 {
        let (topic, pk) = topics[rng.below(topics.len() as u64) as usize];
        let caller = callers[rng.below(callers.len() as u64) as usize];

        // Guarantee at least one explicit removal-between-admission-and-Subscribed-release
        // race per seed while the WAL write is held in flight.
        let force_race = step == 12;
        let action = if force_race { 99 } else { rng.below(100) };

        if force_race {
            // Ensure `caller` is admitted in `pk`, start a write that stays in
            // flight (no clock advance), subscribe_as (admitted with Subscribed
            // held behind the in-flight WAL sync!), then immediately remove
            // `caller` and emit a post-removal item before releasing the clock.
            assigned += 1;
            fact_counts.insert(assigned, 1);
            guarded.insert(pk.to_vec());
            moved.remove(pk);
            members
                .entry(pk.to_vec())
                .or_default()
                .insert(caller.to_vec());
            let add_tok = next_tok;
            next_tok += 1;
            e.command(
                add_tok,
                &Caller::key(topic),
                None,
                vec![RoomFact::AddMember {
                    pk: pk.to_vec(),
                    caller: caller.to_vec(),
                }],
            );
            // Begin append without advancing `SimClock`: write is now in flight.
            e.tick();
            drain_events(&mut e, &mut events);

            // Subscribe as `caller` (live or WAL catch-up) while write is in flight.
            let sub_tok = next_tok;
            next_tok += 1;
            let after_mark = if rng.chance(1, 2) {
                None
            } else {
                catch_ups += 1;
                Some(pos(rng.below(assigned)).into())
            };
            e.subscribe_as_with(sub_tok, caller, topic, after_mark, None, Promise::Durable);
            let initial = after_mark
                .map(|m| collect_history(&history, topic, m))
                .unwrap_or_default();
            subs.insert(
                sub_tok,
                OracleSub {
                    topic: topic.to_vec(),
                    pk: pk.to_vec(),
                    caller: Some(caller.to_vec()),
                    active: true,
                    unsubscribed: false,
                    dropped: false,
                    refused: None,
                    expected_items: initial,
                    expected_end: None,
                    end_lsn: None,
                },
            );
            live_tokens.push(sub_tok);

            // Remove `caller` BEFORE advancing `SimClock` (so Subscribed is still held).
            assigned += 1;
            let rm_lsn = Lsn(assigned);
            fact_counts.insert(assigned, 1);
            msg_seq += 1;
            let rm_body = format!("s{seed}-race-rm{msg_seq}").into_bytes();
            history.push((topic.to_vec(), rm_lsn, Fact::index(0), rm_body.clone()));
            for sub in subs.values_mut() {
                if sub.active && sub.topic == topic {
                    sub.expected_items
                        .push((rm_lsn, Fact::index(0), rm_body.clone()));
                }
            }
            if let Some(set) = members.get_mut(pk) {
                set.remove(caller);
            }
            for sub in subs.values_mut() {
                if sub.active && sub.pk == pk && sub.caller.as_deref() == Some(caller) {
                    sub.active = false;
                    sub.expected_end = Some(RefusalCode::Forbidden);
                    sub.end_lsn = Some(rm_lsn);
                }
            }
            let rm_tok = next_tok;
            next_tok += 1;
            e.command(
                rm_tok,
                &Caller::key(topic),
                None,
                vec![RoomFact::RemoveMember {
                    pk: pk.to_vec(),
                    caller: caller.to_vec(),
                    items: vec![(topic.to_vec(), rm_body)],
                    detail: "race-removed".to_string(),
                }],
            );

            // Emit a post-removal item immediately after removal, still before sync completes.
            assigned += 1;
            let secret_lsn = Lsn(assigned);
            fact_counts.insert(assigned, 1);
            msg_seq += 1;
            let secret_body = format!("s{seed}-post-race-secret-{msg_seq}").into_bytes();
            history.push((
                topic.to_vec(),
                secret_lsn,
                Fact::index(0),
                secret_body.clone(),
            ));
            for sub in subs.values_mut() {
                if sub.active && sub.topic == topic {
                    sub.expected_items
                        .push((secret_lsn, Fact::index(0), secret_body.clone()));
                }
            }
            let sec_tok = next_tok;
            next_tok += 1;
            e.command(
                sec_tok,
                &Caller::key(topic),
                None,
                vec![RoomFact::Emit(vec![(topic.to_vec(), secret_body)])],
            );
            in_flight_races += 1;
        } else if action < 28 {
            // Emit 1 or 2 facts.
            assigned += 1;
            let lsn = Lsn(assigned);
            let nfacts = if rng.chance(1, 3) { 2u32 } else { 1u32 };
            fact_counts.insert(assigned, nfacts);
            let mut facts = Vec::with_capacity(nfacts as usize);
            for fi in 0..nfacts {
                msg_seq += 1;
                let body = format!("s{seed}-e{msg_seq}").into_bytes();
                let target_topic = if fi == 1 {
                    let same_pk: Vec<&[u8]> = topics
                        .iter()
                        .filter_map(|&(t, t_pk)| (t_pk == pk).then_some(t))
                        .collect();
                    same_pk[rng.below(same_pk.len() as u64) as usize]
                } else {
                    topic
                };
                facts.push(RoomFact::Emit(vec![(target_topic.to_vec(), body.clone())]));
                let fact_id = Fact::index(fi);
                history.push((target_topic.to_vec(), lsn, fact_id, body.clone()));
                for sub in subs.values_mut() {
                    if sub.active && sub.topic == target_topic {
                        sub.expected_items.push((lsn, fact_id, body.clone()));
                    }
                }
            }
            let tok = next_tok;
            next_tok += 1;
            e.command(tok, &Caller::key(topic), None, facts);
        } else if action < 42 {
            // Add member.
            assigned += 1;
            fact_counts.insert(assigned, 1);
            guarded.insert(pk.to_vec());
            moved.remove(pk);
            members
                .entry(pk.to_vec())
                .or_default()
                .insert(caller.to_vec());
            let tok = next_tok;
            next_tok += 1;
            e.command(
                tok,
                &Caller::key(topic),
                None,
                vec![RoomFact::AddMember {
                    pk: pk.to_vec(),
                    caller: caller.to_vec(),
                }],
            );
        } else if action < 58 {
            // Remove member with an item in the same record (optionally 2 facts).
            assigned += 1;
            let lsn = Lsn(assigned);
            msg_seq += 1;
            let body0 = format!("s{seed}-rm{msg_seq}").into_bytes();
            let mut facts = vec![RoomFact::RemoveMember {
                pk: pk.to_vec(),
                caller: caller.to_vec(),
                items: vec![(topic.to_vec(), body0.clone())],
                detail: "removed".to_string(),
            }];
            history.push((topic.to_vec(), lsn, Fact::index(0), body0.clone()));
            for sub in subs.values_mut() {
                if sub.active && sub.topic == topic {
                    sub.expected_items
                        .push((lsn, Fact::index(0), body0.clone()));
                }
            }
            if rng.chance(1, 2) {
                msg_seq += 1;
                let body1 = format!("s{seed}-rem-b-{msg_seq}").into_bytes();
                facts.push(RoomFact::Emit(vec![(topic.to_vec(), body1.clone())]));
                history.push((topic.to_vec(), lsn, Fact::index(1), body1.clone()));
                for sub in subs.values_mut() {
                    if sub.active && sub.topic == topic {
                        sub.expected_items
                            .push((lsn, Fact::index(1), body1.clone()));
                    }
                }
                fact_counts.insert(assigned, 2);
            } else {
                fact_counts.insert(assigned, 1);
            }
            guarded.insert(pk.to_vec());
            if let Some(set) = members.get_mut(pk) {
                set.remove(caller);
            }
            for sub in subs.values_mut() {
                if sub.active && sub.pk == pk && sub.caller.as_deref() == Some(caller) {
                    sub.active = false;
                    sub.expected_end = Some(RefusalCode::Forbidden);
                    sub.end_lsn = Some(lsn);
                }
            }
            let tok = next_tok;
            next_tok += 1;
            e.command(tok, &Caller::key(topic), None, facts);
        } else if action < 66 {
            // End entire placement key (all live, catching-up, and anonymous subs).
            assigned += 1;
            let lsn = Lsn(assigned);
            fact_counts.insert(assigned, 1);
            msg_seq += 1;
            let body = format!("s{seed}-mv{msg_seq}").into_bytes();
            history.push((topic.to_vec(), lsn, Fact::index(0), body.clone()));
            for sub in subs.values_mut() {
                if sub.active && sub.topic == topic {
                    sub.expected_items.push((lsn, Fact::index(0), body.clone()));
                }
            }
            moved.insert(pk.to_vec());
            for sub in subs.values_mut() {
                if sub.active && sub.pk == pk {
                    sub.active = false;
                    sub.expected_end = Some(RefusalCode::Moved);
                    sub.end_lsn = Some(lsn);
                }
            }
            let tok = next_tok;
            next_tok += 1;
            e.command(
                tok,
                &Caller::key(topic),
                None,
                vec![RoomFact::MoveScope {
                    pk: pk.to_vec(),
                    target: 2,
                    items: vec![(topic.to_vec(), body)],
                }],
            );
            scope_ends += 1;
        } else if action < 86 {
            // Subscribe via subscribe_as (live, whole resume, or mid-record resume) or anonymous.
            let tok = next_tok;
            next_tok += 1;
            let anonymous = rng.chance(1, 5);
            if anonymous {
                e.subscribe(tok, topic);
                subs.insert(
                    tok,
                    OracleSub {
                        topic: topic.to_vec(),
                        pk: pk.to_vec(),
                        caller: None,
                        active: true,
                        unsubscribed: false,
                        dropped: false,
                        refused: None,
                        expected_items: Vec::new(),
                        expected_end: None,
                        end_lsn: None,
                    },
                );
                live_tokens.push(tok);
            } else {
                let after_mark: Option<Mark> = if assigned == 0 || rng.chance(1, 2) {
                    None
                } else {
                    catch_ups += 1;
                    let pick_lsn = rng.below(assigned + 1);
                    if pick_lsn > 0
                        && fact_counts.get(&pick_lsn).copied().unwrap_or(0) >= 2
                        && rng.chance(1, 3)
                    {
                        Some(Mark::new(Place::new(pos(pick_lsn), Fact::index(0)), None))
                    } else {
                        Some(pos(pick_lsn).into())
                    }
                };
                let promise = if rng.chance(1, 6) {
                    Promise::Replicated
                } else {
                    Promise::Durable
                };
                e.subscribe_as_with(tok, caller, topic, after_mark, None, promise);

                let refused = if moved.contains(pk) {
                    Some(RefusalCode::Moved)
                } else if guarded.contains(pk)
                    && !members.get(pk).is_some_and(|m| m.contains(caller))
                {
                    Some(RefusalCode::Forbidden)
                } else {
                    None
                };
                if let Some(code) = refused {
                    subs.insert(
                        tok,
                        OracleSub {
                            topic: topic.to_vec(),
                            pk: pk.to_vec(),
                            caller: Some(caller.to_vec()),
                            active: false,
                            unsubscribed: false,
                            dropped: false,
                            refused: Some(code),
                            expected_items: Vec::new(),
                            expected_end: None,
                            end_lsn: None,
                        },
                    );
                } else {
                    let initial = after_mark
                        .map(|m| collect_history(&history, topic, m))
                        .unwrap_or_default();
                    subs.insert(
                        tok,
                        OracleSub {
                            topic: topic.to_vec(),
                            pk: pk.to_vec(),
                            caller: Some(caller.to_vec()),
                            active: true,
                            unsubscribed: false,
                            dropped: false,
                            refused: None,
                            expected_items: initial,
                            expected_end: None,
                            end_lsn: None,
                        },
                    );
                    live_tokens.push(tok);
                }
            }
        } else if action < 93 {
            // Signal.
            msg_seq += 1;
            let body = format!("s{seed}-sig{msg_seq}").into_bytes();
            let sig_lsn = Lsn(assigned);
            for sub in subs.values_mut() {
                if sub.active && sub.topic == topic {
                    sub.expected_items
                        .push((sig_lsn, Fact::WHOLE, body.clone()));
                }
            }
            let tok = next_tok;
            next_tok += 1;
            e.signal(tok, topic, Bytes::from(body));
        } else if !live_tokens.is_empty() {
            // Unsubscribe or drop an earlier subscription.
            let idx = rng.below(live_tokens.len() as u64) as usize;
            let tok = live_tokens.swap_remove(idx);
            if let Some(sub) = subs.get_mut(&tok) {
                sub.active = false;
                if rng.chance(1, 2) {
                    sub.unsubscribed = true;
                    e.unsubscribe(tok, &sub.topic);
                } else {
                    sub.dropped = true;
                    let _ = e.drop_subscription(&tok, &sub.topic);
                }
            }
        }

        // Randomly advance simulated disk clock (0 ns keeps appends in flight,
        // partial steps complete some writes, full steps flush everything).
        match rng.below(4) {
            0 => {}
            1 => clock.advance(DISK_LATENCY.0 / 2),
            2 => clock.advance(DISK_LATENCY.0),
            _ => clock.advance(DISK_LATENCY.1),
        }

        if rng.chance(2, 3) {
            e.tick();
            drain_events(&mut e, &mut events);
            while let Some(part) = e.take_catch_up() {
                f.add(part);
            }
        }
        if rng.chance(1, 2) {
            f.step(app.as_ref(), &mut |tok, key, place, body| {
                events.entry(*tok).or_default().push(Event::Push {
                    key: key.to_vec(),
                    lsn: place.lsn(),
                    fact: place.fact(),
                    body: body.to_vec(),
                });
                Delivery::Taken
            });
            if rng.chance(2, 3) {
                while let Some((id, through, how)) = f.take_done() {
                    e.caught_up(id, through, how);
                }
            }
        }
    }

    drive_all(&clock, app.as_ref(), &mut e, &mut f, &mut events);
    verify_oracle(seed, &subs, &events);
    (in_flight_races, scope_ends, catch_ups)
}

#[test]
fn randomized_removal_and_scope_end_oracle_over_sim_wal() {
    let seeds = common::soak_seeds(0x2960_0000, DEFAULT_SEEDS);
    let results = common::each(seeds.clone(), run_randomized_seed);
    let (mut races, mut scope_ends, mut catch_ups) = (0u64, 0u64, 0u64);
    for (r, s, c) in results {
        races += r;
        scope_ends += s;
        catch_ups += c;
    }
    if !common::one_seed() {
        assert!(
            races >= seeds.len() as u64,
            "every seed must exercise removal before Subscribed release ({races} < {})",
            seeds.len()
        );
        assert!(scope_ends > 0, "must exercise ended placement keys");
        assert!(catch_ups > 0, "must exercise WAL catch-up");
    }
}

/// Focused stress test of the hardest window: a member is admitted (live,
/// WAL catch-up, mid-record resume, and `Admit::From` clamp) while prior writes
/// are still in flight on `SimDisk`, and removed BEFORE `Subscribed` is ever
/// released, followed immediately by post-removal items and an optional scope
/// move.
fn run_in_flight_removal_seed(seed: u64) {
    let mut rng = Rng::new(seed ^ 0xA11C_E001);
    let rule = PartitionRule::prefix(b':', 1).unwrap();
    let (clock, _disk, app, mut e, mut f) = open_sim_wal(seed, rule);

    let pk = b"room".to_vec();
    let feed = b"room:feed".to_vec();
    let meta = b"room:meta".to_vec();

    let mut assigned = 0u64;
    let mut next_tok = 1u64;
    let mut history: Vec<(Vec<u8>, Lsn, Fact, Vec<u8>)> = Vec::new();
    let mut subs: BTreeMap<u64, OracleSub> = BTreeMap::new();
    let mut events: HashMap<u64, Vec<Event>> = HashMap::new();

    // Admit alice and bob into `room`.
    for caller in [b"alice".as_slice(), b"bob".as_slice()] {
        assigned += 1;
        let tok = next_tok;
        next_tok += 1;
        e.command(
            tok,
            &Caller::key(&feed),
            None,
            vec![RoomFact::AddMember {
                pk: pk.clone(),
                caller: caller.to_vec(),
            }],
        );
    }

    // Write a randomized history of 2..=6 records (some 2-fact) and optionally
    // flush them so WAL already has durable records for catch-up.
    let pre_records = 2 + rng.below(5);
    let mut two_fact_lsn = None;
    for i in 0..pre_records {
        assigned += 1;
        let lsn = Lsn(assigned);
        let body0 = format!("s{seed}-pre-{i}-0").into_bytes();
        let mut facts = vec![RoomFact::Emit(vec![(feed.clone(), body0.clone())])];
        history.push((feed.clone(), lsn, Fact::index(0), body0));
        if rng.chance(1, 2) {
            let body1 = format!("s{seed}-pre-{i}-1").into_bytes();
            let t = if rng.chance(1, 2) { &feed } else { &meta };
            facts.push(RoomFact::Emit(vec![(t.clone(), body1.clone())]));
            history.push((t.clone(), lsn, Fact::index(1), body1));
            two_fact_lsn = Some(lsn);
        }
        let tok = next_tok;
        next_tok += 1;
        e.command(tok, &Caller::key(&feed), None, facts);
    }

    // Optionally clamp alice to an earlier history position on odd seeds.
    let clamp_lsn = if !seed.is_multiple_of(2) {
        let from = Lsn(2 + rng.below(pre_records));
        assigned += 1;
        let tok = next_tok;
        next_tok += 1;
        e.command(
            tok,
            &Caller::key(&feed),
            None,
            vec![RoomFact::ClampCaller {
                pk: pk.clone(),
                caller: b"alice".to_vec(),
                from,
            }],
        );
        Some(from)
    } else {
        None
    };

    // Make pre-history durable on some seeds, or keep it partially in flight.
    if rng.chance(1, 2) {
        drive_all(&clock, app.as_ref(), &mut e, &mut f, &mut events);
    }

    // Start one more command so a WAL append is GUARANTEED to be in flight with
    // `SimClock` frozen before any of the concurrent subscribes run.
    assigned += 1;
    let hold_lsn = Lsn(assigned);
    let hold_body = format!("s{seed}-hold").into_bytes();
    history.push((feed.clone(), hold_lsn, Fact::index(0), hold_body.clone()));
    let hold_tok = next_tok;
    next_tok += 1;
    e.command(
        hold_tok,
        &Caller::key(&feed),
        None,
        vec![RoomFact::Emit(vec![(feed.clone(), hold_body)])],
    );
    e.tick();
    drain_events(&mut e, &mut events);

    // Open multiple concurrent subscriptions for alice (live, catch-up from 0,
    // mid-history catch-up, mid-record resume, and second topic `room:meta`)
    // plus bob (continuing control subscriber). None can release `Subscribed`
    // yet because `hold_lsn` is still waiting on `SimDisk`!
    let mut sub_specs: Vec<(&[u8], &[u8], Option<Mark>)> = vec![
        (&feed, b"alice", None),
        (&feed, b"alice", Some(pos(0).into())),
        (&meta, b"alice", Some(pos(0).into())),
        (&feed, b"bob", None),
        (&feed, b"bob", Some(pos(0).into())),
    ];
    if let Some(two_lsn) = two_fact_lsn {
        sub_specs.push((
            &feed,
            b"alice",
            Some(Mark::new(Place::new(pos(two_lsn.0), Fact::index(0)), None)),
        ));
    }

    for (topic, caller, ask_after) in sub_specs {
        let tok = next_tok;
        next_tok += 1;
        let promise = if rng.chance(1, 4) {
            Promise::Replicated
        } else {
            Promise::Durable
        };
        e.subscribe_as_with(tok, caller, topic, ask_after, None, promise);

        let effective_after = if caller == b"alice"
            && let Some(from) = clamp_lsn
        {
            Some(Mark::whole(pos(from.0)))
        } else {
            ask_after
        };
        let initial = effective_after
            .map(|m| collect_history(&history, topic, m))
            .unwrap_or_default();
        subs.insert(
            tok,
            OracleSub {
                topic: topic.to_vec(),
                pk: pk.clone(),
                caller: Some(caller.to_vec()),
                active: true,
                unsubscribed: false,
                dropped: false,
                refused: None,
                expected_items: initial,
                expected_end: None,
                end_lsn: None,
            },
        );
    }

    // Confirm zero `Subscribed` answers have escaped yet while WAL sync is held.
    drain_events(&mut e, &mut events);
    for &tok in subs.keys() {
        let got = events.get(&tok).map(Vec::as_slice).unwrap_or(&[]);
        assert!(
            !got.iter().any(|ev| matches!(ev, Event::Subscribed(_))),
            "seed {seed} tok {tok}: Subscribed escaped before RemoveMember while WAL sync held: {got:?}"
        );
    }

    // NOW remove alice BEFORE `SimClock` advances!
    assigned += 1;
    let rm_lsn = Lsn(assigned);
    let rm_body = format!("s{seed}-alice-kicked").into_bytes();
    history.push((feed.clone(), rm_lsn, Fact::index(0), rm_body.clone()));
    for sub in subs.values_mut() {
        if sub.active && sub.topic == feed {
            sub.expected_items
                .push((rm_lsn, Fact::index(0), rm_body.clone()));
        }
    }
    for sub in subs.values_mut() {
        if sub.active && sub.caller.as_deref() == Some(b"alice".as_slice()) {
            sub.active = false;
            sub.expected_end = Some(RefusalCode::Forbidden);
            sub.end_lsn = Some(rm_lsn);
        }
    }
    let rm_tok = next_tok;
    next_tok += 1;
    e.command(
        rm_tok,
        &Caller::key(&feed),
        None,
        vec![RoomFact::RemoveMember {
            pk: pk.clone(),
            caller: b"alice".to_vec(),
            items: vec![(feed.clone(), rm_body)],
            detail: "kicked before release".to_string(),
        }],
    );

    // Emit 2..=4 post-removal items on BOTH `room:feed` and `room:meta`.
    let post_count = 2 + rng.below(3);
    for i in 0..post_count {
        assigned += 1;
        let lsn = Lsn(assigned);
        let b_feed = format!("s{seed}-secret-feed-{i}").into_bytes();
        let b_meta = format!("s{seed}-secret-meta-{i}").into_bytes();
        history.push((feed.clone(), lsn, Fact::index(0), b_feed.clone()));
        history.push((meta.clone(), lsn, Fact::index(1), b_meta.clone()));
        for sub in subs.values_mut() {
            if sub.active && sub.topic == feed {
                sub.expected_items
                    .push((lsn, Fact::index(0), b_feed.clone()));
            }
            if sub.active && sub.topic == meta {
                sub.expected_items
                    .push((lsn, Fact::index(1), b_meta.clone()));
            }
        }
        let tok = next_tok;
        next_tok += 1;
        e.command(
            tok,
            &Caller::key(&feed),
            None,
            vec![
                RoomFact::Emit(vec![(feed.clone(), b_feed)]),
                RoomFact::Emit(vec![(meta.clone(), b_meta)]),
            ],
        );
    }

    // Half the seeds also end the whole placement key afterwards so bob's
    // live and catching-up streams are cut cleanly at the MoveScope record.
    if rng.chance(1, 2) {
        assigned += 1;
        let mv_lsn = Lsn(assigned);
        let mv_body = format!("s{seed}-scope-moved").into_bytes();
        history.push((feed.clone(), mv_lsn, Fact::index(0), mv_body.clone()));
        for sub in subs.values_mut() {
            if sub.active && sub.topic == feed {
                sub.expected_items
                    .push((mv_lsn, Fact::index(0), mv_body.clone()));
            }
            if sub.active {
                sub.active = false;
                sub.expected_end = Some(RefusalCode::Moved);
                sub.end_lsn = Some(mv_lsn);
            }
        }
        let tok = next_tok;
        e.command(
            tok,
            &Caller::key(&feed),
            None,
            vec![RoomFact::MoveScope {
                pk: pk.clone(),
                target: 1,
                items: vec![(feed.clone(), mv_body)],
            }],
        );
    }

    // Advance simulated disk clock in small randomized chunks while interleaving
    // engine ticks and WAL catch-up follower steps.
    for _ in 0..32 {
        clock.advance(DISK_LATENCY.0 / 2 + rng.below(DISK_LATENCY.0));
        e.tick();
        drain_events(&mut e, &mut events);
        while let Some(part) = e.take_catch_up() {
            f.add(part);
        }
        f.step(app.as_ref(), &mut |tok, key, place, body| {
            events.entry(*tok).or_default().push(Event::Push {
                key: key.to_vec(),
                lsn: place.lsn(),
                fact: place.fact(),
                body: body.to_vec(),
            });
            Delivery::Taken
        });
        if rng.chance(1, 2) {
            while let Some((id, through, how)) = f.take_done() {
                e.caught_up(id, through, how);
            }
        }
    }

    drive_all(&clock, app.as_ref(), &mut e, &mut f, &mut events);
    verify_oracle(seed, &subs, &events);
}

#[test]
fn concurrent_removal_before_subscribed_release_never_leaks_live_or_catchup() {
    let seeds = common::soak_seeds(0x2961_0000, DEFAULT_SEEDS);
    let _ = common::each(seeds, run_in_flight_removal_seed);
}
