//! Deterministic and randomized oracle tests for placement-key subscription
//! ends from `App::apply`, `App::admit` / `Engine::subscribe_as` ordering
//! (including removals applied between admission and durability release),
//! catch-up cutoff draining, cold kernel-table parking, and replay no-ops.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use zr_base::Rng;
use zr_core::{
    Admit, App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Fact, KeyRange, Log, Lsn,
    Mark, NotLoaded, PartitionId, PartitionRule, Place, Position, Promise, Publish, QueryCtx,
    ReadSet, Refusal, RefusalCode, SnapshotCtx, StateRead, StateStore, StateVersion, StoreError,
    TableId, TableSpec, Timer, Timestamp,
};
use zr_state::MemStore;
use zr_testkit::MemLog;

use zero_rs_engine::{
    Caller, CatchUpFollower, Core, Delivery, Engine, EngineConfig, Outcome, SPLICE_MAX,
};

// ---- shared room / scope test application

#[derive(Clone, Debug)]
enum RoomFact {
    /// Emit `(topic, body)` pairs without modifying membership.
    Emit(Vec<(Vec<u8>, Vec<u8>)>),
    /// Allow `caller` under placement key `pk`.
    AddMember { pk: Vec<u8>, caller: Vec<u8> },
    /// Remove `caller` under `pk`, emit items in this fact, and request ending
    /// `caller`'s authenticated subscriptions under `pk`.
    RemoveMember {
        pk: Vec<u8>,
        caller: Vec<u8>,
        items: Vec<(Vec<u8>, Vec<u8>)>,
        detail: String,
    },
    /// Mark placement key `pk` moved to `target`, emit items, and request
    /// ending every subscription under `pk`.
    MoveScope {
        pk: Vec<u8>,
        target: PartitionId,
        items: Vec<(Vec<u8>, Vec<u8>)>,
    },
    /// Configure `admit` for `(pk, caller)` to return `Admit::From(lsn)`.
    ClampCaller {
        pk: Vec<u8>,
        caller: Vec<u8>,
        from: Lsn,
    },
    /// Make `admit` panic for `(pk, caller)`.
    PanicCaller { pk: Vec<u8>, caller: Vec<u8> },
    /// Schedule a durable timer carrying `pk` in its payload.
    ArmTimer {
        id: u64,
        due: u64,
        key: Vec<u8>,
        pk: Vec<u8>,
        target: PartitionId,
    },
}

#[derive(Default)]
struct RoomState {
    /// `pk -> set of admitted caller bytes`. When `pk` is present here with a
    /// non-empty entry (or explicitly tracked in `guarded`), only listed
    /// callers are admitted.
    guarded: BTreeSet<Vec<u8>>,
    members: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>,
    /// `pk -> moved target partition`.
    moved: BTreeMap<Vec<u8>, PartitionId>,
    /// `(pk, caller) -> forced resume Lsn`.
    clamps: BTreeMap<(Vec<u8>, Vec<u8>), Lsn>,
    /// `(pk, caller)` pairs that intentionally panic inside `admit`.
    panics: BTreeSet<(Vec<u8>, Vec<u8>)>,
}

struct RoomApp {
    rule: PartitionRule,
}

impl RoomApp {
    fn whole() -> RoomApp {
        RoomApp {
            rule: PartitionRule::WholeKey,
        }
    }

    fn prefix(sep: u8, fields: u8) -> RoomApp {
        RoomApp {
            rule: PartitionRule::prefix(sep, fields).unwrap(),
        }
    }

    fn pk<'a>(&self, key: &'a [u8]) -> &'a [u8] {
        self.rule.placement_key(key).unwrap_or(key)
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

type TopicPair = (Vec<u8>, Vec<u8>);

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
                if let Some(set) = state.members.get_mut(pk) {
                    set.remove(caller);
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
            RoomFact::PanicCaller { pk, caller } => {
                state.panics.insert((pk.clone(), caller.clone()));
            }
            RoomFact::ArmTimer {
                id,
                due,
                key,
                pk,
                target,
            } => {
                let mut payload = Vec::with_capacity(4 + pk.len());
                payload.extend_from_slice(&target.to_le_bytes());
                payload.extend_from_slice(pk);
                ctx.timers
                    .set(Timer::new(*id, Timestamp(*due), key.clone(), payload));
            }
        }
    }

    fn query(&self, _state: &RoomState, _query: &(), _ctx: &QueryCtx<'_>) {}

    fn publish(&self, _key: &[u8], fact: &RoomFact, out: &mut Publish<'_>) {
        let items = match fact {
            RoomFact::Emit(items)
            | RoomFact::RemoveMember { items, .. }
            | RoomFact::MoveScope { items, .. } => items.as_slice(),
            _ => &[],
        };
        for (topic, body) in items {
            out.push(topic, body);
        }
    }

    fn on_timer(&self, _state: &RoomState, timer: &Timer) -> Option<Self::Command> {
        if timer.payload.len() < 4 {
            return None;
        }
        let target = u32::from_le_bytes(timer.payload[..4].try_into().ok()?);
        let pk = timer.payload[4..].to_vec();
        Some(vec![RoomFact::MoveScope {
            pk,
            target,
            items: vec![(timer.key.clone(), b"timer-final".to_vec())],
        }])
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
        if state.panics.contains(&(pk.to_vec(), caller.to_vec())) {
            panic!("boom in admit");
        }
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
            RoomFact::PanicCaller { pk, caller } => {
                out.push(6);
                put_bytes(out, pk);
                put_bytes(out, caller);
            }
            RoomFact::ArmTimer {
                id,
                due,
                key,
                pk,
                target,
            } => {
                out.push(7);
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&due.to_le_bytes());
                put_bytes(out, key);
                put_bytes(out, pk);
                out.extend_from_slice(&target.to_le_bytes());
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<RoomFact>, CodecError> {
        let Some((&tag, mut rest)) = bytes.split_first() else {
            return Err(CodecError::new("empty fact"));
        };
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
            6 => RoomFact::PanicCaller {
                pk: take_bytes(&mut rest)?,
                caller: take_bytes(&mut rest)?,
            },
            7 => RoomFact::ArmTimer {
                id: take_u64(&mut rest)?,
                due: take_u64(&mut rest)?,
                key: take_bytes(&mut rest)?,
                pk: take_bytes(&mut rest)?,
                target: take_u32(&mut rest)?,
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
    Lagged {
        key: Vec<u8>,
        lsn: Lsn,
    },
    Unsubscribed,
    Refused {
        code: RefusalCode,
        partition: Option<PartitionId>,
    },
}

fn pos(lsn: u64) -> Position {
    Position {
        partition: 0,
        lsn: Lsn(lsn),
    }
}

fn drain_events(e: &mut Engine<RoomApp, u64, ()>, log: &mut HashMap<u64, Vec<Event>>) {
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
            Outcome::Lagged { key, position } => Event::Lagged {
                key: key.to_vec(),
                lsn: position.lsn,
            },
            Outcome::Unsubscribed => Event::Unsubscribed,
            Outcome::Refused(refusal) => Event::Refused {
                code: refusal.code,
                partition: refusal.partition,
            },
            _ => continue,
        };
        log.entry(tok).or_default().push(ev);
    }
}

fn drive_all(
    app: &RoomApp,
    e: &mut Engine<RoomApp, u64, ()>,
    f: &mut CatchUpFollower<u64>,
    events: &mut HashMap<u64, Vec<Event>>,
) {
    for _ in 0..2_000 {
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
    panic!("engine and catch-up follower did not drain");
}

fn open_room(
    app: Arc<RoomApp>,
    cfg: EngineConfig,
) -> (MemLog, Engine<RoomApp, u64, ()>, CatchUpFollower<u64>) {
    let mem = MemLog::new();
    let reader = mem.reopen().reader().unwrap();
    let rule = cfg.partition_rule;
    let engine = Engine::open(app, (), Box::new(mem.reopen()), None, cfg).unwrap();
    let follower = CatchUpFollower::new(vec![reader]).with_partition_rule(rule);
    (mem, engine, follower)
}

#[test]
fn admit_yes_from_refuse_and_panic_handling() {
    let app = Arc::new(RoomApp::whole());
    let (mem, mut e, mut f) = open_room(Arc::clone(&app), EngineConfig::default());
    let mut events = HashMap::new();

    // Records 1..=3 emit messages; record 4 clamps bob to Lsn(1), carol to
    // Lsn(4) (exact assigned -> live with caller preserved!), dave to Lsn(99)
    // (past assigned -> held refusal), and eve to panic inside admit.
    for i in 1u64..=3 {
        e.command(
            i,
            &Caller::key(b"room"),
            None,
            vec![RoomFact::Emit(vec![(
                b"room".to_vec(),
                format!("m{i}").into_bytes(),
            )])],
        );
    }
    e.command(
        4,
        &Caller::key(b"room"),
        None,
        vec![
            RoomFact::ClampCaller {
                pk: b"room".to_vec(),
                caller: b"bob".to_vec(),
                from: Lsn(1),
            },
            RoomFact::ClampCaller {
                pk: b"room".to_vec(),
                caller: b"carol".to_vec(),
                from: Lsn(4),
            },
            RoomFact::ClampCaller {
                pk: b"room".to_vec(),
                caller: b"dave".to_vec(),
                from: Lsn(99),
            },
            RoomFact::PanicCaller {
                pk: b"room".to_vec(),
                caller: b"eve".to_vec(),
            },
        ],
    );
    drive_all(&app, &mut e, &mut f, &mut events);

    // Admit::Yes live + duplicate refusal.
    e.subscribe_as(10, b"alice", b"room", None);
    e.subscribe_as(10, b"alice", b"room", None);
    // Admit::From(1): resumes from after Lsn(1) even though caller asked live.
    e.subscribe_as(11, b"bob", b"room", None);
    // Admit::From(4) == assigned: registers live keeping caller = Some(b"carol").
    e.subscribe_as(12, b"carol", b"room", Some(pos(0).into()));
    // Admit::From(99) > assigned: refused BadMessage / no-such-position.
    e.subscribe_as(13, b"dave", b"room", None);
    // Panic inside admit: caught -> Internal without poisoning engine.
    e.subscribe_as(14, b"eve", b"room", None);
    drive_all(&app, &mut e, &mut f, &mut events);

    assert_eq!(
        events[&10],
        vec![
            Event::Refused {
                code: RefusalCode::BadMessage,
                partition: None,
            },
            Event::Subscribed(Lsn(4)),
        ]
    );
    assert_eq!(
        events[&11],
        vec![
            Event::Subscribed(Lsn(1)),
            Event::Push {
                key: b"room".to_vec(),
                lsn: Lsn(2),
                fact: Fact::index(0),
                body: b"m2".to_vec(),
            },
            Event::Push {
                key: b"room".to_vec(),
                lsn: Lsn(3),
                fact: Fact::index(0),
                body: b"m3".to_vec(),
            },
        ]
    );
    assert_eq!(events[&12], vec![Event::Subscribed(Lsn(4))]);
    assert!(matches!(
        events[&13].as_slice(),
        [Event::Refused {
            code: RefusalCode::NotFound | RefusalCode::BadMessage,
            ..
        }]
    ));
    assert_eq!(
        events[&14],
        vec![Event::Refused {
            code: RefusalCode::Internal,
            partition: None,
        }]
    );

    // Removing carol ends token 12, proving Admit::From(assigned) kept caller.
    e.command(
        5,
        &Caller::key(b"room"),
        None,
        vec![RoomFact::RemoveMember {
            pk: b"room".to_vec(),
            caller: b"carol".to_vec(),
            items: vec![(b"room".to_vec(), b"m5".to_vec())],
            detail: "kicked".into(),
        }],
    );
    drive_all(&app, &mut e, &mut f, &mut events);
    assert!(events[&12].contains(&Event::Ended {
        key: b"room".to_vec(),
        code: RefusalCode::Forbidden,
        partition: None,
    }));

    // Admit::Refuse(Moved) is held while durability is paused, and beats `after > assigned`.
    mem.hold(true);
    e.command(
        6,
        &Caller::key(b"old-scope"),
        None,
        vec![RoomFact::MoveScope {
            pk: b"old-scope".to_vec(),
            target: 3,
            items: vec![],
        }],
    );
    e.subscribe_as(15, b"alice", b"old-scope", Some(pos(999).into()));
    e.tick();
    drain_events(&mut e, &mut events);
    assert!(
        !events.contains_key(&15),
        "Moved refusal from admit must wait for durability"
    );
    mem.hold(false);
    drive_all(&app, &mut e, &mut f, &mut events);
    assert_eq!(
        events[&15],
        vec![Event::Refused {
            code: RefusalCode::Moved,
            partition: Some(3),
        }]
    );

    // Admit::From(0) when log was released past Lsn(1) yields Subscribed + Lagged.
    let mut releaser = mem.reopen();
    releaser.release_before(Lsn(4)).unwrap();
    e.command(
        7,
        &Caller::key(b"room2"),
        None,
        vec![RoomFact::ClampCaller {
            pk: b"room2".to_vec(),
            caller: b"frank".to_vec(),
            from: Lsn(0),
        }],
    );
    drive_all(&app, &mut e, &mut f, &mut events);
    e.subscribe_as(16, b"frank", b"room2", None);
    drive_all(&app, &mut e, &mut f, &mut events);
    assert_eq!(
        events[&16],
        vec![
            Event::Subscribed(Lsn(0)),
            Event::Lagged {
                key: b"room2".to_vec(),
                lsn: Lsn(4),
            },
        ]
    );
}

#[test]
fn end_subscriptions_delivers_all_facts_of_record_across_prefix_and_replay_noops() {
    let app = Arc::new(RoomApp::prefix(0x1F, 2));
    let cfg = EngineConfig {
        partition_rule: app.rule,
        ..EngineConfig::default()
    };
    let (mem, mut e, mut f) = open_room(Arc::clone(&app), cfg);
    let mut events = HashMap::new();

    e.subscribe_as(1, b"alice", b"acme\x1Fr1\x1Fmsgs", None);
    e.subscribe_as(2, b"bob", b"acme\x1Fr1\x1Fpresence", None);
    e.subscribe_as(3, b"alice", b"acme\x1Fr2\x1Fmsgs", None);
    drive_all(&app, &mut e, &mut f, &mut events);

    // Record 1: fact 0 moves acme\x1Fr1 AND publishes f0; fact 1 also publishes f1.
    // Every fact of record 1 MUST be delivered BEFORE Ended.
    e.command(
        10,
        &Caller::key(b"acme\x1Fr1\x1Fmsgs"),
        None,
        vec![
            RoomFact::MoveScope {
                pk: b"acme\x1Fr1".to_vec(),
                target: 5,
                items: vec![
                    (b"acme\x1Fr1\x1Fmsgs".to_vec(), b"f0-msg".to_vec()),
                    (b"acme\x1Fr1\x1Fpresence".to_vec(), b"f0-pres".to_vec()),
                ],
            },
            RoomFact::Emit(vec![(b"acme\x1Fr1\x1Fmsgs".to_vec(), b"f1-msg".to_vec())]),
        ],
    );
    // Signal and later record after the move must NOT reach tokens 1 or 2.
    e.signal(11, b"acme\x1Fr1\x1Fmsgs", Bytes::from_static(b"post-sig"));
    e.command(
        12,
        &Caller::key(b"acme\x1Fr1\x1Fmsgs"),
        None,
        vec![RoomFact::Emit(vec![(
            b"acme\x1Fr1\x1Fmsgs".to_vec(),
            b"post-rec".to_vec(),
        )])],
    );
    // Unrelated prefix acme\x1Fr2 stays subscribed.
    e.command(
        13,
        &Caller::key(b"acme\x1Fr2\x1Fmsgs"),
        None,
        vec![RoomFact::Emit(vec![(
            b"acme\x1Fr2\x1Fmsgs".to_vec(),
            b"r2-alive".to_vec(),
        )])],
    );
    drive_all(&app, &mut e, &mut f, &mut events);

    assert_eq!(
        events[&1],
        vec![
            Event::Subscribed(Lsn(0)),
            Event::Push {
                key: b"acme\x1Fr1\x1Fmsgs".to_vec(),
                lsn: Lsn(1),
                fact: Fact::index(0),
                body: b"f0-msg".to_vec(),
            },
            Event::Push {
                key: b"acme\x1Fr1\x1Fmsgs".to_vec(),
                lsn: Lsn(1),
                fact: Fact::index(1),
                body: b"f1-msg".to_vec(),
            },
            Event::Ended {
                key: b"acme\x1Fr1\x1Fmsgs".to_vec(),
                code: RefusalCode::Moved,
                partition: Some(5),
            },
        ]
    );
    assert_eq!(
        events[&2],
        vec![
            Event::Subscribed(Lsn(0)),
            Event::Push {
                key: b"acme\x1Fr1\x1Fpresence".to_vec(),
                lsn: Lsn(1),
                fact: Fact::index(0),
                body: b"f0-pres".to_vec(),
            },
            Event::Ended {
                key: b"acme\x1Fr1\x1Fpresence".to_vec(),
                code: RefusalCode::Moved,
                partition: Some(5),
            },
        ]
    );
    assert_eq!(
        events[&3],
        vec![
            Event::Subscribed(Lsn(0)),
            Event::Push {
                key: b"acme\x1Fr2\x1Fmsgs".to_vec(),
                lsn: Lsn(3),
                fact: Fact::index(0),
                body: b"r2-alive".to_vec(),
            },
        ]
    );

    // Replaying the same log records on a follower Core is a clean primary-only no-op.
    let mut follower_core = Core::new(Arc::clone(&app), 0, 1024, 1 << 20);
    let mut reader = mem.reopen().reader().unwrap();
    reader
        .read(Lsn(1), 100, &mut |lsn, payload| {
            follower_core.apply_record(lsn, payload).unwrap();
            Ok(())
        })
        .unwrap();
    assert_eq!(follower_core.applied(), Lsn(3));
}

#[test]
fn end_subscriptions_for_matches_exact_caller_and_never_anonymous() {
    let app = Arc::new(RoomApp::whole());
    let (_mem, mut e, mut f) = open_room(Arc::clone(&app), EngineConfig::default());
    let mut events = HashMap::new();

    e.command(
        1,
        &Caller::key(b"room"),
        None,
        vec![RoomFact::Emit(vec![(b"room".to_vec(), b"m1".to_vec())])],
    );
    drive_all(&app, &mut e, &mut f, &mut events);

    // Anonymous legacy live (1) & catch-up (2), explicit empty caller (3),
    // alice live (4) & catch-up (5), bob live (6).
    e.subscribe(1, b"room");
    e.subscribe_after(2, b"room", pos(0));
    e.subscribe_as(3, b"", b"room", None);
    e.subscribe_as(4, b"alice", b"room", None);
    e.subscribe_as(5, b"alice", b"room", Some(pos(0).into()));
    e.subscribe_as(6, b"bob", b"room", None);

    // End caller b"": MUST end token 3 only, leaving anonymous 1 & 2 intact.
    e.command(
        2,
        &Caller::key(b"room"),
        None,
        vec![RoomFact::RemoveMember {
            pk: b"room".to_vec(),
            caller: b"".to_vec(),
            items: vec![(b"room".to_vec(), b"m2".to_vec())],
            detail: "empty-removed".into(),
        }],
    );
    // End caller b"alice": MUST end tokens 4 (live) and 5 (catch-up) after m3.
    e.command(
        3,
        &Caller::key(b"room"),
        None,
        vec![RoomFact::RemoveMember {
            pk: b"room".to_vec(),
            caller: b"alice".to_vec(),
            items: vec![(b"room".to_vec(), b"m3".to_vec())],
            detail: "alice-removed".into(),
        }],
    );
    // Record 4: only tokens 1, 2, 6 should receive m4.
    e.command(
        4,
        &Caller::key(b"room"),
        None,
        vec![RoomFact::Emit(vec![(b"room".to_vec(), b"m4".to_vec())])],
    );
    drive_all(&app, &mut e, &mut f, &mut events);

    let bodies = |tok: u64| -> Vec<&[u8]> {
        events[&tok]
            .iter()
            .filter_map(|ev| match ev {
                Event::Push { body, .. } => Some(body.as_slice()),
                _ => None,
            })
            .collect()
    };
    let ended = |tok: u64| -> bool {
        events[&tok]
            .iter()
            .any(|ev| matches!(ev, Event::Ended { .. }))
    };

    assert_eq!(bodies(1), [b"m2".as_slice(), b"m3", b"m4"]);
    assert!(!ended(1));
    assert_eq!(bodies(2), [b"m1".as_slice(), b"m2", b"m3", b"m4"]);
    assert!(!ended(2));
    assert_eq!(bodies(3), [b"m2".as_slice()]);
    assert!(ended(3));
    assert_eq!(bodies(4), [b"m2".as_slice(), b"m3"]);
    assert!(ended(4));
    assert_eq!(bodies(5), [b"m1".as_slice(), b"m2", b"m3"]);
    assert!(ended(5));
    assert_eq!(bodies(6), [b"m2".as_slice(), b"m3", b"m4"]);
    assert!(!ended(6));
}

#[test]
fn removal_between_admission_and_durability_release_live_and_catchup() {
    let app = Arc::new(RoomApp::whole());
    let (mem, mut e, mut f) = open_room(Arc::clone(&app), EngineConfig::default());
    let mut events = HashMap::new();

    // Pause durability for the entire admission + removal sequence.
    mem.hold(true);
    e.command(
        1,
        &Caller::key(b"room"),
        None,
        vec![
            RoomFact::AddMember {
                pk: b"room".to_vec(),
                caller: b"alice".to_vec(),
            },
            RoomFact::AddMember {
                pk: b"room".to_vec(),
                caller: b"bob".to_vec(),
            },
            RoomFact::Emit(vec![(b"room".to_vec(), b"m1".to_vec())]),
        ],
    );
    e.command(
        2,
        &Caller::key(b"room"),
        None,
        vec![RoomFact::Emit(vec![(b"room".to_vec(), b"m2".to_vec())])],
    );

    // Admit alice live (10) and catching up (11), plus bob live (12).
    // None of their Subscribed replies can release while mem is held.
    e.subscribe_as(10, b"alice", b"room", None);
    e.subscribe_as(11, b"alice", b"room", Some(pos(0).into()));
    e.subscribe_as(12, b"bob", b"room", None);

    // Apply alice's removal BEFORE her Subscribed answer is durable.
    e.command(
        3,
        &Caller::key(b"room"),
        None,
        vec![RoomFact::RemoveMember {
            pk: b"room".to_vec(),
            caller: b"alice".to_vec(),
            items: vec![(b"room".to_vec(), b"m3".to_vec())],
            detail: "removed-before-sync".into(),
        }],
    );
    // Subscribe attempt after removal (still undurable) must be refused held.
    e.subscribe_as(13, b"alice", b"room", None);
    // Secret message decided after removal must never reach alice.
    e.command(
        4,
        &Caller::key(b"room"),
        None,
        vec![RoomFact::Emit(vec![(
            b"room".to_vec(),
            b"m4-secret".to_vec(),
        )])],
    );
    e.tick();
    drain_events(&mut e, &mut events);
    assert!(events.is_empty(), "nothing may release before durability");

    mem.hold(false);
    drive_all(&app, &mut e, &mut f, &mut events);

    assert_eq!(
        events[&10],
        vec![
            Event::Subscribed(Lsn(2)),
            Event::Push {
                key: b"room".to_vec(),
                lsn: Lsn(3),
                fact: Fact::index(0),
                body: b"m3".to_vec(),
            },
            Event::Ended {
                key: b"room".to_vec(),
                code: RefusalCode::Forbidden,
                partition: None,
            },
        ]
    );
    assert_eq!(
        events[&11],
        vec![
            Event::Subscribed(Lsn(0)),
            Event::Push {
                key: b"room".to_vec(),
                lsn: Lsn(1),
                fact: Fact::index(2),
                body: b"m1".to_vec(),
            },
            Event::Push {
                key: b"room".to_vec(),
                lsn: Lsn(2),
                fact: Fact::index(0),
                body: b"m2".to_vec(),
            },
            Event::Push {
                key: b"room".to_vec(),
                lsn: Lsn(3),
                fact: Fact::index(0),
                body: b"m3".to_vec(),
            },
            Event::Ended {
                key: b"room".to_vec(),
                code: RefusalCode::Forbidden,
                partition: None,
            },
        ]
    );
    assert_eq!(
        events[&12],
        vec![
            Event::Subscribed(Lsn(2)),
            Event::Push {
                key: b"room".to_vec(),
                lsn: Lsn(3),
                fact: Fact::index(0),
                body: b"m3".to_vec(),
            },
            Event::Push {
                key: b"room".to_vec(),
                lsn: Lsn(4),
                fact: Fact::index(0),
                body: b"m4-secret".to_vec(),
            },
        ]
    );
    assert_eq!(
        events[&13],
        vec![Event::Refused {
            code: RefusalCode::Forbidden,
            partition: None,
        }]
    );
}

#[test]
fn stop_suppresses_end_notice_when_subscribed_was_not_yet_durable() {
    let app = Arc::new(RoomApp::whole());
    let (mem, mut e, mut f) = open_room(Arc::clone(&app), EngineConfig::default());
    let mut events = HashMap::new();

    // Token 1 durably subscribed on room-a at Lsn(1).
    e.command(
        1,
        &Caller::key(b"room-a"),
        None,
        vec![RoomFact::Emit(vec![(b"room-a".to_vec(), b"a1".to_vec())])],
    );
    e.subscribe_as(1, b"alice", b"room-a", None);
    drive_all(&app, &mut e, &mut f, &mut events);
    events.clear();

    // Pause durability; subscribe token 1 on room-b at undurable Lsn(2), then
    // end both room-a and room-b at undurable Lsn(3), then fail the append.
    mem.hold(true);
    e.command(
        2,
        &Caller::key(b"room-b"),
        None,
        vec![RoomFact::Emit(vec![(b"room-b".to_vec(), b"b2".to_vec())])],
    );
    e.subscribe_as(1, b"alice", b"room-b", None);
    e.command(
        3,
        &Caller::key(b"room-a"),
        None,
        vec![
            RoomFact::MoveScope {
                pk: b"room-a".to_vec(),
                target: 2,
                items: vec![],
            },
            RoomFact::MoveScope {
                pk: b"room-b".to_vec(),
                target: 2,
                items: vec![],
            },
        ],
    );
    mem.fail_next_appends(1);
    mem.hold(false);
    for _ in 0..10 {
        e.tick();
        drain_events(&mut e, &mut events);
    }

    let evs = &events[&1];
    assert!(evs.contains(&Event::Refused {
        code: RefusalCode::Stopped,
        partition: None,
    }));
    assert!(evs.contains(&Event::Ended {
        key: b"room-a".to_vec(),
        code: RefusalCode::Stopped,
        partition: None,
    }));
    assert!(
        !evs.iter()
            .any(|ev| matches!(ev, Event::Ended { key, .. } if key == b"room-b")),
        "unplaced room-b subscription must not emit Ended on stop: {evs:?}"
    );
}

#[test]
fn catchup_ended_with_more_than_splice_max_parked_drains_via_part_items() {
    let app = Arc::new(RoomApp::whole());
    let (_mem, mut e, mut f) = open_room(Arc::clone(&app), EngineConfig::default());
    let mut events = HashMap::new();

    for i in 1u64..=2 {
        e.command(
            i,
            &Caller::key(b"room"),
            None,
            vec![RoomFact::Emit(vec![(
                b"room".to_vec(),
                format!("m{i}").into_bytes(),
            )])],
        );
    }
    drive_all(&app, &mut e, &mut f, &mut events);

    // Start catch-up after Lsn(0) and hand out Part::Log without completing it yet.
    e.subscribe_as(50, b"alice", b"room", Some(pos(0).into()));
    e.tick();
    drain_events(&mut e, &mut events);
    let log_part = e.take_catch_up().expect("Part::Log queued");
    f.add(log_part);

    // While Part::Log is running, write SPLICE_MAX + 5 records, then the ending
    // record, then 3 post-end records.
    let extra = SPLICE_MAX as u64 + 5;
    for i in 3..=(2 + extra) {
        e.command(
            i,
            &Caller::key(b"room"),
            None,
            vec![RoomFact::Emit(vec![(
                b"room".to_vec(),
                format!("m{i}").into_bytes(),
            )])],
        );
    }
    let end_lsn = 3 + extra;
    e.command(
        end_lsn,
        &Caller::key(b"room"),
        None,
        vec![RoomFact::RemoveMember {
            pk: b"room".to_vec(),
            caller: b"alice".to_vec(),
            items: vec![(b"room".to_vec(), format!("m{end_lsn}").into_bytes())],
            detail: "tail-end".into(),
        }],
    );
    for i in (end_lsn + 1)..=(end_lsn + 3) {
        e.command(
            i,
            &Caller::key(b"room"),
            None,
            vec![RoomFact::Emit(vec![(
                b"room".to_vec(),
                format!("post-{i}").into_bytes(),
            )])],
        );
    }

    drive_all(&app, &mut e, &mut f, &mut events);

    let mut expected = vec![Event::Subscribed(Lsn(0))];
    for i in 1..=end_lsn {
        expected.push(Event::Push {
            key: b"room".to_vec(),
            lsn: Lsn(i),
            fact: Fact::index(0),
            body: format!("m{i}").into_bytes(),
        });
    }
    expected.push(Event::Ended {
        key: b"room".to_vec(),
        code: RefusalCode::Forbidden,
        partition: None,
    });
    assert_eq!(events[&50], expected);
}

#[test]
fn timer_triggered_end_and_timer_limit_breach_rollback() {
    // Part A: a record whose apply records end_subscriptions and then breaches
    // max_timers with a timer it did not declare is refused without emitting
    // its Ended(Moved). The state holds part of it, so the partition stops,
    // and the subscriber is told that instead (D-L2-1).
    {
        let app = Arc::new(RoomApp::whole());
        let cfg = EngineConfig {
            max_timers: 1,
            ..EngineConfig::default()
        };
        let (_mem, mut e, mut f) = open_room(Arc::clone(&app), cfg);
        let mut events = HashMap::new();

        e.set_time(Timestamp(10));
        e.subscribe_as(1, b"alice", b"room", None);
        e.command(
            2,
            &Caller::key(b"room"),
            None,
            vec![RoomFact::ArmTimer {
                id: 1,
                due: 100,
                key: b"room".to_vec(),
                pk: b"room".to_vec(),
                target: 4,
            }],
        );
        drive_all(&app, &mut e, &mut f, &mut events);

        e.command(
            3,
            &Caller::key(b"room"),
            None,
            vec![
                RoomFact::MoveScope {
                    pk: b"room".to_vec(),
                    target: 9,
                    items: vec![(b"room".to_vec(), b"rolled-back".to_vec())],
                },
                RoomFact::ArmTimer {
                    id: 2,
                    due: 200,
                    key: b"room".to_vec(),
                    pk: b"room".to_vec(),
                    target: 9,
                },
            ],
        );
        drive_all(&app, &mut e, &mut f, &mut events);
        assert!(matches!(events[&3].as_slice(), [Event::Refused { .. }]));
        assert_eq!(
            events[&1],
            vec![
                Event::Subscribed(Lsn(0)),
                Event::Ended {
                    key: b"room".to_vec(),
                    code: RefusalCode::Stopped,
                    partition: None,
                },
            ]
        );
        assert!(e.is_stopped());
    }

    // Part B: a due timer whose apply calls end_subscriptions delivers the
    // timer record's item and then Ended(Moved(4)).
    {
        let app = Arc::new(RoomApp::whole());
        let (_mem, mut e, mut f) = open_room(Arc::clone(&app), EngineConfig::default());
        let mut events = HashMap::new();

        e.set_time(Timestamp(10));
        e.subscribe_as(1, b"alice", b"room", None);
        e.command(
            2,
            &Caller::key(b"room"),
            None,
            vec![RoomFact::ArmTimer {
                id: 1,
                due: 100,
                key: b"room".to_vec(),
                pk: b"room".to_vec(),
                target: 4,
            }],
        );
        drive_all(&app, &mut e, &mut f, &mut events);

        e.set_time(Timestamp(100));
        drive_all(&app, &mut e, &mut f, &mut events);
        assert_eq!(
            events[&1],
            vec![
                Event::Subscribed(Lsn(0)),
                Event::Push {
                    key: b"room".to_vec(),
                    lsn: Lsn(2),
                    fact: Fact::index(0),
                    body: b"timer-final".to_vec(),
                },
                Event::Ended {
                    key: b"room".to_vec(),
                    code: RefusalCode::Moved,
                    partition: Some(4),
                },
            ]
        );
    }
}

// ---- cold kernel-table parking for App::admit

const MEMBERS: TableId = TableId(1);

struct ColdVersion {
    inner: Arc<dyn StateVersion>,
}

impl StateVersion for ColdVersion {
    fn position(&self) -> Lsn {
        self.inner.position()
    }
    fn kept(&self, older: Lsn) -> u64 {
        self.inner.kept(older)
    }
    fn get_in_memory(&self, _table: TableId, _key: &[u8]) -> Result<Option<&[u8]>, NotLoaded> {
        Err(NotLoaded)
    }
    fn get(&self, table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, StoreError> {
        self.inner.get(table, key, out)
    }
    fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StoreError> {
        self.inner.range(table, range, limit, visit)
    }
}

#[derive(Clone, Debug)]
enum TableCmd {
    Add(Vec<u8>),
    /// Reads the member key before deleting it so the removal itself parks when
    /// the row is cold.
    ReadAndRemove(Vec<u8>),
}

#[derive(Clone, Debug)]
enum TableFact {
    Put(Vec<u8>),
    Del(Vec<u8>),
}

struct TableRoomApp {
    specs: Vec<TableSpec>,
    prefetch_calls: AtomicUsize,
}

impl TableRoomApp {
    fn new() -> TableRoomApp {
        TableRoomApp {
            specs: vec![TableSpec::records(MEMBERS, "members")],
            prefetch_calls: AtomicUsize::new(0),
        }
    }
}

impl App for TableRoomApp {
    type Command = TableCmd;
    type Query = ();
    type Fact = TableFact;
    type Reply = ();
    type Answer = ();
    type Rejection = ();
    type State = ();

    fn init(&self, _partition: PartitionId) {}

    fn tables(&self) -> &[TableSpec] {
        &self.specs
    }

    fn snapshot(&self, _state: &(), _ctx: SnapshotCtx, _out: &mut Vec<u8>) -> bool {
        true
    }

    fn restore(&self, _bytes: &[u8], _ctx: SnapshotCtx) -> Result<(), CodecError> {
        Ok(())
    }

    fn prefetch_admit(&self, _key: &[u8], caller: &[u8], reads: &mut ReadSet) {
        self.prefetch_calls.fetch_add(1, Ordering::Relaxed);
        reads.key(MEMBERS, caller);
    }

    fn decide(
        &self,
        _state: &(),
        command: &TableCmd,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<TableFact>,
    ) -> Result<(), ()> {
        match command {
            TableCmd::Add(who) => facts.push(TableFact::Put(who.clone())),
            TableCmd::ReadAndRemove(who) => {
                let _ = ctx.store.get(MEMBERS, who);
                facts.push(TableFact::Del(who.clone()));
            }
        }
        Ok(())
    }

    fn apply(&self, _state: &mut (), fact: &TableFact, ctx: &mut ApplyCtx<'_>) {
        match fact {
            TableFact::Put(who) => ctx.store.put(MEMBERS, who, b"1"),
            TableFact::Del(who) => {
                ctx.store.delete(MEMBERS, who);
                ctx.end_subscriptions_for(
                    ctx.key,
                    who,
                    Refusal::new(RefusalCode::Forbidden, "removed"),
                );
            }
        }
    }

    fn query(&self, _state: &(), _query: &(), _ctx: &QueryCtx<'_>) {}

    fn admit(
        &self,
        _state: &(),
        _key: &[u8],
        caller: &[u8],
        _after: Option<Lsn>,
        store: &dyn StateRead,
    ) -> Admit {
        match store.get(MEMBERS, caller) {
            Ok(Some(_)) => Admit::Yes,
            Ok(None) => Admit::Refuse(Refusal::new(RefusalCode::Forbidden, "not a member")),
            Err(NotLoaded) => Admit::Refuse(Refusal::new(RefusalCode::Internal, "missed")),
        }
    }

    fn encode_fact(&self, fact: &TableFact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match fact {
            TableFact::Put(who) => {
                out.push(1);
                put_bytes(out, who);
            }
            TableFact::Del(who) => {
                out.push(2);
                put_bytes(out, who);
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<TableFact>, CodecError> {
        let Some((&tag, mut rest)) = bytes.split_first() else {
            return Err(CodecError::new("empty"));
        };
        let who = take_bytes(&mut rest)?;
        match tag {
            1 => Ok(DecodeOutcome::Value(TableFact::Put(who))),
            2 => Ok(DecodeOutcome::Value(TableFact::Del(who))),
            _ => Err(CodecError::new("bad tag")),
        }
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

#[test]
fn cold_row_table_admit_parks_and_orders_behind_pending_removal() {
    let app = Arc::new(TableRoomApp::new());
    let mem = MemLog::new();
    let cfg = EngineConfig::default();

    // Seed Lsn(1) adding alice and bob into kernel table MEMBERS.
    {
        let mut e: Engine<TableRoomApp, u64, ()> = Engine::open(
            Arc::clone(&app),
            (),
            Box::new(mem.reopen()),
            None,
            cfg.clone(),
        )
        .unwrap();
        e.command(
            1,
            &Caller::key(b"room"),
            None,
            TableCmd::Add(b"alice".to_vec()),
        );
        e.command(
            2,
            &Caller::key(b"room"),
            None,
            TableCmd::Add(b"bob".to_vec()),
        );
        for _ in 0..50 {
            e.tick();
            while e.next_outcome().is_some() {}
            if e.is_idle() {
                break;
            }
        }
    }

    // Reopen from a Core replayed to Lsn(2) with a published MemStore wrapped
    // in ColdVersion so every read misses memory and requires a LoadJob.
    let mut store = MemStore::new(app.tables());
    let mut core = Core::new(Arc::clone(&app), 0, 1024, 1 << 20);
    let mut reader = mem.reopen().reader().unwrap();
    reader
        .read(Lsn(1), 100, &mut |lsn, payload| {
            let writer = store.record(lsn).expect("record not yet applied");
            core.apply_record_to(lsn, payload, writer).unwrap();
            Ok(())
        })
        .unwrap();
    let inner = store.publish().expect("published table version at Lsn(2)");
    assert_eq!(inner.position(), Lsn(2));
    let mut e: Engine<TableRoomApp, u64, ()> =
        Engine::from_core(core, (), Box::new(mem.reopen()), cfg).unwrap();
    e.take_version(Arc::new(ColdVersion {
        inner: Arc::clone(&inner),
    }));
    e.tick();

    // (a) subscribe_as for cold row "alice" parks, invokes prefetch_admit, then admits.
    e.subscribe_as(10, b"alice", b"room", None);
    assert!(e.next_outcome().is_none(), "must park on cold row");
    assert!(app.prefetch_calls.load(Ordering::Relaxed) >= 1);
    let mut got_10 = None;
    for _ in 0..20 {
        while let Some(mut job) = e.next_load() {
            job.run(inner.as_ref());
            e.loaded(job);
        }
        e.tick();
        while let Some((tok, outcome)) = e.next_outcome() {
            if tok == 10 {
                got_10 = Some(outcome);
            }
        }
        if got_10.is_some() {
            break;
        }
    }
    assert!(
        matches!(got_10, Some(Outcome::Subscribed { .. })),
        "expected Subscribed for alice, got {got_10:?}"
    );

    // (b) Cold removal command for "bob" parks at head of "room"'s chain; a
    // subsequent subscribe_as for "bob" queues behind it and is refused after
    // the removal runs.
    e.command(
        20,
        &Caller::key(b"room"),
        None,
        TableCmd::ReadAndRemove(b"bob".to_vec()),
    );
    e.subscribe_as(21, b"bob", b"room", None);
    assert!(e.next_outcome().is_none());
    let mut got = HashMap::new();
    for _ in 0..100 {
        while let Some(mut job) = e.next_load() {
            job.run(inner.as_ref());
            e.loaded(job);
        }
        e.tick();
        while let Some((tok, outcome)) = e.next_outcome() {
            got.insert(tok, outcome);
        }
        if got.contains_key(&20) && got.contains_key(&21) {
            break;
        }
    }
    assert!(matches!(got.get(&20), Some(Outcome::Accepted { .. })));
    assert!(matches!(
        got.get(&21),
        Some(Outcome::Refused(r)) if r.code == RefusalCode::Forbidden
    ));
}

// ---- multi-seed randomized concurrent subscribe / removal oracle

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

fn sim_seeds() -> u64 {
    std::env::var("ZR_SIM_SEEDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(256)
}

#[test]
fn randomized_concurrent_subscribe_and_removal_oracle() {
    let total_seeds = sim_seeds();
    let callers: [&[u8]; 4] = [b"alice", b"bob", b"carol", b""];

    for seed in 0..total_seeds {
        let mut rng = Rng::new(seed ^ 0x51A7_9E37_79B9_7F4A);
        let use_prefix = seed.is_multiple_of(2);
        let app = if use_prefix {
            Arc::new(RoomApp::prefix(0x1F, 2))
        } else {
            Arc::new(RoomApp::whole())
        };
        let cfg = EngineConfig {
            partition_rule: app.rule,
            ..EngineConfig::default()
        };
        let (mem, mut e, mut f) = open_room(Arc::clone(&app), cfg);

        let topics: [(&[u8], &[u8]); 3] = if use_prefix {
            [
                (b"t\x1Fs1\x1Fa", b"t\x1Fs1"),
                (b"t\x1Fs1\x1Fb", b"t\x1Fs1"),
                (b"t\x1Fs2\x1Fa", b"t\x1Fs2"),
            ]
        } else {
            [(b"s1", b"s1"), (b"s1", b"s1"), (b"s2", b"s2")]
        };

        let mut next_tok = 1u64;
        let mut assigned = 0u64;
        let mut msg_seq = 0u64;
        let mut history: Vec<(Vec<u8>, Lsn, Fact, Vec<u8>)> = Vec::new();
        let mut last_fact_counts: HashMap<u64, u32> = HashMap::new();
        let mut members: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>> = BTreeMap::new();
        let mut moved: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut guarded: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut subs: BTreeMap<u64, OracleSub> = BTreeMap::new();
        let mut live_tokens: Vec<u64> = Vec::new();
        let mut events: HashMap<u64, Vec<Event>> = HashMap::new();

        let steps = 40 + rng.below(30);
        for _ in 0..steps {
            // Randomly toggle durability hold to exercise admission-before-sync races.
            if rng.chance(1, 3) {
                mem.hold(rng.chance(1, 2));
            }
            let (topic, pk) = topics[rng.below(topics.len() as u64) as usize];
            let caller = callers[rng.below(callers.len() as u64) as usize];
            let action = rng.below(100);

            if action < 28 {
                // Multi-fact publish (1 or 2 facts).
                let fact_count = 1 + rng.below(2) as u32;
                let mut facts = Vec::new();
                assigned += 1;
                let lsn = Lsn(assigned);
                last_fact_counts.insert(assigned, fact_count);
                for fi in 0..fact_count {
                    msg_seq += 1;
                    let body = format!("s{seed}-m{msg_seq}").into_bytes();
                    let target_topic = if use_prefix && pk == b"t\x1Fs1" && rng.chance(1, 2) {
                        topics[rng.below(2) as usize].0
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
            } else if action < 40 {
                // Add member.
                assigned += 1;
                last_fact_counts.insert(assigned, 1);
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
            } else if action < 55 {
                // Remove member with an item in the same record (and sometimes a second fact).
                assigned += 1;
                let lsn = Lsn(assigned);
                msg_seq += 1;
                let body0 = format!("s{seed}-rm{msg_seq}").into_bytes();
                let mut facts = vec![RoomFact::RemoveMember {
                    pk: pk.to_vec(),
                    caller: caller.to_vec(),
                    items: vec![(topic.to_vec(), body0.clone())],
                    detail: "rm".into(),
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
                    let body1 = format!("s{seed}-rem2-{msg_seq}").into_bytes();
                    facts.push(RoomFact::Emit(vec![(topic.to_vec(), body1.clone())]));
                    history.push((topic.to_vec(), lsn, Fact::index(1), body1.clone()));
                    for sub in subs.values_mut() {
                        if sub.active && sub.topic == topic {
                            sub.expected_items
                                .push((lsn, Fact::index(1), body1.clone()));
                        }
                    }
                    last_fact_counts.insert(assigned, 2);
                } else {
                    last_fact_counts.insert(assigned, 1);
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
            } else if action < 62 {
                // Move whole placement scope (ends all subs under pk, anonymous included).
                assigned += 1;
                let lsn = Lsn(assigned);
                last_fact_counts.insert(assigned, 1);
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
            } else if action < 84 {
                // Subscribe via subscribe_as (live, whole resume, or mid-record resume) or legacy subscribe.
                let tok = next_tok;
                next_tok += 1;
                let legacy = rng.chance(1, 5);
                if legacy {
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
                        let pick_lsn = rng.below(assigned + 1);
                        if pick_lsn > 0
                            && last_fact_counts.get(&pick_lsn).copied().unwrap_or(0) >= 2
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
                        let mut initial = Vec::new();
                        if let Some(mark) = after_mark {
                            let ask_lsn = mark.lsn();
                            let ask_fact = mark.fact();
                            for (t, lsn, fi, body) in &history {
                                if t != topic {
                                    continue;
                                }
                                let keep = if ask_fact.is_whole() {
                                    *lsn > ask_lsn
                                } else {
                                    *lsn > ask_lsn || (*lsn == ask_lsn && *fi > ask_fact)
                                };
                                if keep {
                                    initial.push((*lsn, *fi, body.clone()));
                                }
                            }
                        }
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
            } else if action < 92 {
                // Signal.
                msg_seq += 1;
                let body = format!("s{seed}-sig{msg_seq}").into_bytes();
                let sig_place_lsn = Lsn(assigned);
                for sub in subs.values_mut() {
                    if sub.active && sub.topic == topic {
                        sub.expected_items
                            .push((sig_place_lsn, Fact::WHOLE, body.clone()));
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

            // Interleave partial engine ticks and catch-up follower steps.
            if rng.chance(1, 2) {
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

        // Release durability hold and drain everything to idle.
        mem.hold(false);
        drive_all(&app, &mut e, &mut f, &mut events);

        // Verify every subscription against its exact ground-truth oracle.
        for (tok, sub) in &subs {
            let evs = events.get(tok).map(Vec::as_slice).unwrap_or(&[]);
            if let Some(want_code) = sub.refused {
                assert_eq!(
                    evs.len(),
                    1,
                    "seed {seed} tok {tok}: refused sub got extra events {evs:?}"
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
                            "seed {seed} tok {tok}: Subscribed out of order: {evs:?}"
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
                    other => panic!("seed {seed} tok {tok}: unexpected event {other:?}"),
                }
            }
            assert_eq!(
                sub_answers, 1,
                "seed {seed} tok {tok}: must receive Subscribed once: {evs:?}"
            );

            if sub.dropped || sub.unsubscribed {
                // Must still be a strict prefix of expected_items (never a post-removal item!).
                assert!(
                    got_items.len() <= sub.expected_items.len(),
                    "seed {seed} tok {tok}: got more items than expected"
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
                "seed {seed} tok {tok}: exact item stream mismatch"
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
}
