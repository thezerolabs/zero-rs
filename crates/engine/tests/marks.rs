//! Fact-indexed pushes, intra-record resume marks, the fast path at the last
//! assigned record, and `Outcome::follow`.

use std::sync::Arc;

use bytes::Bytes;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Fact, Follow, Log, Lsn, Mark,
    Next, PartitionId, Place, Position, QueryCtx, RefusalCode,
};
use zr_testkit::MemLog;

use zero_rs_engine::{
    Caller, CatchUpFollower, Delivery, Durability, Engine, EngineConfig, Outcome,
};

/// Test application whose command emits a chosen list of tagged facts.
/// Each fact `(tag, publish_flag)` encodes as 2 bytes; `publish_all` overrides
/// `publish` to model an application upgrade that starts publishing skipped
/// facts as well.
#[derive(Clone, Copy)]
struct Multi {
    publish_all: bool,
}

impl App for Multi {
    type Command = Vec<(u8, bool)>;
    type Query = ();
    type Fact = (u8, bool);
    type Reply = ();
    type Answer = Vec<u8>;
    type Rejection = ();
    type State = Vec<u8>;

    fn init(&self, _partition: PartitionId) -> Self::State {
        Vec::new()
    }

    fn decide(
        &self,
        _state: &Self::State,
        command: &Self::Command,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        facts.extend_from_slice(command);
        Ok(())
    }

    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, _ctx: &mut ApplyCtx<'_>) {
        state.push(fact.0);
    }

    fn query(
        &self,
        state: &Self::State,
        _query: &Self::Query,
        _ctx: &QueryCtx<'_>,
    ) -> Self::Answer {
        state.clone()
    }

    fn publish(&self, key: &[u8], fact: &Self::Fact, out: &mut zr_core::Publish<'_>) {
        if self.publish_all || fact.1 {
            out.push(key, &[fact.0]);
        }
    }

    fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.push(fact.0);
        out.push(u8::from(fact.1));
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        if bytes.len() != 2 {
            return Err(CodecError::new("expected 2-byte fact"));
        }
        Ok(DecodeOutcome::Value((bytes[0], bytes[1] != 0)))
    }

    fn encode_reply(&self, _reply: &Self::Reply, _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }
}

fn pos(lsn: u64) -> Position {
    Position {
        partition: 0,
        lsn: Lsn(lsn),
    }
}

fn settle<A: App>(e: &mut Engine<A, u64, ()>) -> Vec<(u64, Outcome<A>)> {
    let mut out = Vec::new();
    for _ in 0..100 {
        e.tick();
        while let Some(item) = e.next_outcome() {
            out.push(item);
        }
        if e.is_idle() {
            break;
        }
    }
    out
}

fn drive_all(
    app: &Multi,
    e: &mut Engine<Multi, u64, ()>,
    f: &mut CatchUpFollower<u64>,
) -> Vec<(u64, Outcome<Multi>)> {
    let mut out = Vec::new();
    for _ in 0..200 {
        e.tick();
        while let Some(item) = e.next_outcome() {
            out.push(item);
        }
        while let Some(part) = e.take_catch_up() {
            f.add(part);
        }
        let mut moved = false;
        while f.step(app, &mut |token, key, place, body| {
            out.push((
                *token,
                Outcome::Push {
                    key: key.clone(),
                    place,
                    body: body.clone(),
                },
            ));
            Delivery::Taken
        }) {
            moved = true;
        }
        while let Some((id, through, how)) = f.take_done() {
            e.caught_up(id, through, how);
            moved = true;
        }
        if !moved && e.is_idle() && f.is_empty() {
            break;
        }
    }
    out
}

fn pushes_of(out: &[(u64, Outcome<Multi>)], token: u64) -> Vec<(u64, Fact, u8)> {
    out.iter()
        .filter_map(|(t, o)| match o {
            Outcome::Push { place, body, .. } if *t == token => {
                Some((place.lsn().0, place.fact(), body[0]))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn a_records_pushes_carry_the_index_of_their_fact() {
    let app = Multi { publish_all: false };
    let mut e: Engine<Multi, u64, ()> = Engine::open(
        Arc::new(app),
        (),
        Box::new(MemLog::new()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    e.subscribe(1, b"k");
    e.command(
        2,
        &Caller::key(b"k"),
        None,
        vec![(b'a', true), (b'b', false), (b'c', true)],
    );
    let out = settle(&mut e);
    assert_eq!(
        pushes_of(&out, 1),
        vec![(1, Fact::index(0), b'a'), (1, Fact::index(2), b'c')]
    );
}

#[test]
fn a_signal_carries_whole() {
    let app = Multi { publish_all: false };
    let mut e: Engine<Multi, u64, ()> = Engine::open(
        Arc::new(app),
        (),
        Box::new(MemLog::new()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    e.subscribe(1, b"k");
    e.command(2, &Caller::key(b"k"), None, vec![(b'a', true)]);
    e.signal(3, b"k", Bytes::from_static(b"s"));
    let out = settle(&mut e);
    assert_eq!(
        pushes_of(&out, 1),
        vec![(1, Fact::index(0), b'a'), (1, Fact::WHOLE, b's')]
    );
}

#[test]
fn live_and_catch_up_number_a_records_pushes_alike() {
    let app = Multi { publish_all: false };
    let mut e: Engine<Multi, u64, ()> = Engine::open(
        Arc::new(app),
        (),
        Box::new(MemLog::new()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);
    e.subscribe(1, b"k");
    e.command(
        10,
        &Caller::key(b"k"),
        None,
        vec![(b'a', true), (b'b', false), (b'c', true), (b'd', true)],
    );
    e.command(
        11,
        &Caller::key(b"k"),
        None,
        vec![(b'x', false), (b'y', true)],
    );
    let live = settle(&mut e);

    e.subscribe_after(2, b"k", pos(0));
    let caught = drive_all(&app, &mut e, &mut f);
    assert_eq!(pushes_of(&live, 1), pushes_of(&caught, 2));
}

#[test]
fn a_resume_after_a_fact_gets_the_rest_of_the_record_then_the_later_ones() {
    let app = Multi { publish_all: false };
    let log = MemLog::new();
    let mut e: Engine<Multi, u64, ()> = Engine::open(
        Arc::new(app),
        (),
        Box::new(log.clone()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);
    e.subscribe(1, b"k");
    e.command(
        10,
        &Caller::key(b"k"),
        None,
        vec![(b'a', true), (b'b', false), (b'c', true), (b'd', true)],
    );
    settle(&mut e);

    // P == A in the same run (served from the last-record cache).
    let mark_a0 = Mark::index(pos(1), 0);
    e.subscribe_after(2, b"k", mark_a0);
    let out_same = settle(&mut e);
    assert_eq!(out_same[0], (2, Outcome::Subscribed { mark: mark_a0 }));
    assert_eq!(
        pushes_of(&out_same, 2),
        vec![(1, Fact::index(2), b'c'), (1, Fact::index(3), b'd')]
    );
    assert!(e.take_catch_up().is_none());

    // Add a second record so P < A, and resume after (1, 0) and (1, 2).
    e.command(
        11,
        &Caller::key(b"k"),
        None,
        vec![(b'e', true), (b'f', true)],
    );
    settle(&mut e);
    e.subscribe_after(3, b"k", Mark::index(pos(1), 0));
    e.subscribe_after(4, b"k", Mark::index(pos(1), 2));
    let out_past = drive_all(&app, &mut e, &mut f);
    assert_eq!(
        pushes_of(&out_past, 3),
        vec![
            (1, Fact::index(2), b'c'),
            (1, Fact::index(3), b'd'),
            (2, Fact::index(0), b'e'),
            (2, Fact::index(1), b'f'),
        ]
    );
    assert_eq!(
        pushes_of(&out_past, 4),
        vec![
            (1, Fact::index(3), b'd'),
            (2, Fact::index(0), b'e'),
            (2, Fact::index(1), b'f'),
        ]
    );

    // P == A after a restart (last-record cache is empty; served by one-record catch-up).
    drop(f);
    drop(e);
    let mut e2: Engine<Multi, u64, ()> = Engine::open(
        Arc::new(app),
        (),
        Box::new(log),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    let mut f2 = CatchUpFollower::new(vec![e2.reader().unwrap()]);
    let mark_end = Mark::index(pos(2), 0);
    e2.subscribe_after(5, b"k", mark_end);
    let out_reopen = drive_all(&app, &mut e2, &mut f2);
    assert_eq!(out_reopen[0], (5, Outcome::Subscribed { mark: mark_end }));
    assert_eq!(pushes_of(&out_reopen, 5), vec![(2, Fact::index(1), b'f')]);
    // Live delivery still follows the catch-up.
    e2.command(12, &Caller::key(b"k"), None, vec![(b'g', true)]);
    let after_live = settle(&mut e2);
    assert_eq!(pushes_of(&after_live, 5), vec![(3, Fact::index(0), b'g')]);
}

#[test]
fn a_resume_at_the_last_record_under_relaxed_in_the_run_is_served_at_once() {
    let app = Multi { publish_all: false };
    let log = MemLog::new();
    log.hold(true);
    let cfg = EngineConfig {
        durability: Durability::Relaxed,
        ..EngineConfig::default()
    };
    let mut e: Engine<Multi, u64, ()> =
        Engine::open(Arc::new(app), (), Box::new(log.clone()), None, cfg).unwrap();
    e.subscribe(1, b"k");
    e.command(
        10,
        &Caller::key(b"k"),
        None,
        vec![(b'a', true), (b'b', true), (b'c', true)],
    );
    // Log is held so nothing is durable yet, yet live pushes leave at once.
    assert_eq!(e.durable(), Lsn::ZERO);
    let mut initial = Vec::new();
    while let Some(item) = e.next_outcome() {
        initial.push(item);
    }
    assert_eq!(pushes_of(&initial, 1).len(), 3);

    // Resume inside the undurable last record: served immediately without sync.
    let mark = Mark::index(pos(1), 0);
    e.subscribe_after(2, b"k", mark);
    let mut resumed = Vec::new();
    while let Some(item) = e.next_outcome() {
        resumed.push(item);
    }
    assert_eq!(e.durable(), Lsn::ZERO);
    assert!(e.take_catch_up().is_none());
    assert_eq!(resumed[0], (2, Outcome::Subscribed { mark }));
    assert_eq!(
        pushes_of(&resumed, 2),
        vec![(1, Fact::index(1), b'b'), (1, Fact::index(2), b'c')]
    );
    log.hold(false);
}

#[test]
fn a_resume_after_a_fact_of_a_released_record_lags_at_the_first_position() {
    let app = Multi { publish_all: false };
    let mut log = MemLog::new();
    let mut e: Engine<Multi, u64, ()> = Engine::open(
        Arc::new(app),
        (),
        Box::new(log.clone()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    e.subscribe(1, b"k");
    e.command(
        10,
        &Caller::key(b"k"),
        None,
        vec![(b'a', true), (b'b', true)],
    );
    e.command(11, &Caller::key(b"k"), None, vec![(b'c', true)]);
    settle(&mut e);

    // Release record 1 (first becomes 2).
    log.release_before(Lsn(2)).unwrap();
    let mark = Mark::index(pos(1), 0);
    e.subscribe_after(2, b"k", mark);
    let out = settle(&mut e);
    assert_eq!(
        out,
        vec![
            (2, Outcome::Subscribed { mark }),
            (
                2,
                Outcome::Lagged {
                    key: Bytes::from_static(b"k"),
                    position: pos(2),
                }
            ),
        ]
    );
    // Also lags when the released record is the last assigned record itself.
    log.release_before(Lsn(3)).unwrap();
    let mark_last = Mark::index(pos(2), 0);
    e.subscribe_after(3, b"k", mark_last);
    let out_last = settle(&mut e);
    assert_eq!(
        out_last,
        vec![
            (3, Outcome::Subscribed { mark: mark_last }),
            (
                3,
                Outcome::Lagged {
                    key: Bytes::from_static(b"k"),
                    position: pos(3),
                }
            ),
        ]
    );
}

#[test]
fn a_mark_with_a_fact_at_position_zero_is_refused() {
    let app = Multi { publish_all: false };
    let mut e: Engine<Multi, u64, ()> = Engine::open(
        Arc::new(app),
        (),
        Box::new(MemLog::new()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    e.subscribe_after(1, b"k", Mark::index(pos(0), 0));
    e.subscribe_after(2, b"k", Mark::new(Place::untold(pos(0)), None));
    e.subscribe_after(
        3,
        b"k",
        Position {
            partition: 9,
            lsn: Lsn(0),
        },
    );
    let out = settle(&mut e);
    assert_eq!(out[0].0, 1);
    assert_eq!(out[0].1.refusal().unwrap().code, RefusalCode::BadMessage);
    assert_eq!(out[1].0, 2);
    assert_eq!(out[1].1.refusal().unwrap().code, RefusalCode::BadMessage);
    assert_eq!(out[2].0, 3);
    assert_eq!(
        out[2].1.refusal(),
        Some(&zr_core::Refusal::no_such_position())
    );
}

#[test]
fn a_catch_up_that_lags_inside_a_record_resumes_after_the_subscribers_last_push_with_nothing_twice()
{
    let app = Multi { publish_all: false };
    let cfg = EngineConfig {
        max_parked: 2,
        ..EngineConfig::default()
    };
    let mut e: Engine<Multi, u64, ()> =
        Engine::open(Arc::new(app), (), Box::new(MemLog::new()), None, cfg).unwrap();
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);
    e.command(
        10,
        &Caller::key(b"k"),
        None,
        vec![(b'a', true), (b'b', true), (b'c', true)],
    );
    e.command(
        11,
        &Caller::key(b"k"),
        None,
        vec![(b'd', true), (b'e', true)],
    );
    settle(&mut e);

    let mut follow = Follow::new();
    let mut received = Vec::new();
    e.subscribe_after(1, b"k", pos(0));
    for (_, o) in settle(&mut e) {
        o.follow(&mut follow);
    }
    while let Some(part) = e.take_catch_up() {
        f.add(part);
    }
    // Accept exactly one item of record 1 (fact 0), then report Full so the
    // follower pauses inside record 1.
    let mut taken = 0;
    for _ in 0..2 {
        f.step(&app, &mut |_, _, place, body| {
            if taken == 0 {
                taken += 1;
                follow.push(place);
                received.push((place.lsn().0, place.fact(), body[0]));
                Delivery::Taken
            } else {
                Delivery::Full
            }
        });
    }
    assert_eq!(received, vec![(1, Fact::index(0), b'a')]);

    // Overflow `max_parked` (2) while paused inside record 1.
    e.command(
        12,
        &Caller::key(b"k"),
        None,
        vec![(b'f', true), (b'g', true), (b'h', true)],
    );
    settle(&mut e);
    // Let the follower notice `stop` and report back.
    while f.step(&app, &mut |_, _, _, _| Delivery::Full) {}
    let mut next_step = None;
    while let Some((id, through, how)) = f.take_done() {
        e.caught_up(id, through, how);
    }
    for (_, o) in settle(&mut e) {
        if let Some(n) = o.follow(&mut follow) {
            next_step = Some(n);
        }
    }
    let resume_mark = match next_step {
        Some(Next::ResumeAfter(m)) => m,
        other => panic!("expected ResumeAfter after receiving a push, got {other:?}"),
    };
    assert_eq!(resume_mark, Mark::index(pos(1), 0));

    // Resume after the subscriber's exact mark.
    e.subscribe_after(2, b"k", resume_mark);
    let rest = drive_all(&app, &mut e, &mut f);
    for (t, o) in &rest {
        if *t == 2
            && let Outcome::Push { place, body, .. } = o
        {
            received.push((place.lsn().0, place.fact(), body[0]));
        }
    }
    assert_eq!(
        received,
        vec![
            (1, Fact::index(0), b'a'),
            (1, Fact::index(1), b'b'),
            (1, Fact::index(2), b'c'),
            (2, Fact::index(0), b'd'),
            (2, Fact::index(1), b'e'),
            (3, Fact::index(0), b'f'),
            (3, Fact::index(1), b'g'),
            (3, Fact::index(2), b'h'),
        ]
    );
}

#[test]
fn a_resume_across_a_new_version_of_publish_skips_the_facts_had_and_no_others() {
    let v1 = Multi { publish_all: false };
    let v2 = Multi { publish_all: true };
    let log = MemLog::new();
    let mut e1: Engine<Multi, u64, ()> = Engine::open(
        Arc::new(v1),
        (),
        Box::new(log.clone()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    e1.subscribe(1, b"k");
    e1.command(
        10,
        &Caller::key(b"k"),
        None,
        vec![(b'a', true), (b'b', false), (b'c', true), (b'd', false)],
    );
    let live = settle(&mut e1);
    assert_eq!(
        pushes_of(&live, 1),
        vec![(1, Fact::index(0), b'a'), (1, Fact::index(2), b'c')]
    );
    drop(e1);

    // Reopen under v2, which now publishes every fact. Resuming after (1, 0)
    // skips only fact 0 and delivers facts 1, 2 and 3.
    let mut e2: Engine<Multi, u64, ()> = Engine::open(
        Arc::new(v2),
        (),
        Box::new(log),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    let mut f2 = CatchUpFollower::new(vec![e2.reader().unwrap()]);
    e2.subscribe_after(2, b"k", Mark::index(pos(1), 0));
    let out = drive_all(&v2, &mut e2, &mut f2);
    assert_eq!(
        pushes_of(&out, 2),
        vec![
            (1, Fact::index(1), b'b'),
            (1, Fact::index(2), b'c'),
            (1, Fact::index(3), b'd'),
        ]
    );
}

#[test]
fn outcome_follow_applies_the_lagged_rule() {
    let mut follow = Follow::new();
    let sub = Outcome::<Multi>::Subscribed {
        mark: Mark::whole(pos(0)),
    };
    assert_eq!(sub.follow(&mut follow), None);
    let lag = Outcome::<Multi>::Lagged {
        key: Bytes::from_static(b"k"),
        position: pos(5),
    };
    assert_eq!(lag.follow(&mut follow), Some(Next::ReadState(pos(5))));

    let push = Outcome::<Multi>::Push {
        key: Bytes::from_static(b"k"),
        place: Place::index(pos(6), 1),
        body: Bytes::from_static(b"x"),
    };
    assert_eq!(push.follow(&mut follow), None);
    assert_eq!(
        lag.follow(&mut follow),
        Some(Next::ResumeAfter(Mark::index(pos(6), 1)))
    );
}
