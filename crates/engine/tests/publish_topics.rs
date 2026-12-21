//! Multi-topic `App::publish` delivery, byte-level placement-key enforcement,
//! mid-record resume caching, and topic catch-up on `Engine` and
//! `CatchUpFollower`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use zr_core::record::RecordView;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Fact, Log, Lsn, Mark,
    PartitionId, PartitionRule, Position, Publish, PublishBuf, QueryCtx,
};
use zr_testkit::MemLog;

use zero_rs_engine::{
    Caller, CatchUpFollower, Delivery, Durability, Engine, EngineConfig, Outcome,
};

/// One `(topic, body)` pair a fact emits.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Emit {
    topic: Vec<u8>,
    body: Vec<u8>,
}

/// Application whose command is a list of facts, where each fact carries the
/// exact `(topic, body)` pairs it asks [`App::publish`] to emit.
#[derive(Default)]
struct TopicApp {
    publish_calls: AtomicUsize,
}

impl App for TopicApp {
    type Command = Vec<Vec<Emit>>;
    type Query = ();
    type Fact = Vec<Emit>;
    type Reply = ();
    type Answer = ();
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        _state: &u64,
        command: &Self::Command,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<(), ()> {
        facts.extend(command.iter().cloned());
        Ok(())
    }

    fn apply(&self, state: &mut u64, _fact: &Self::Fact, _ctx: &mut ApplyCtx<'_>) {
        *state += 1;
    }

    fn query(&self, _state: &u64, _query: &(), _ctx: &QueryCtx<'_>) {}

    fn publish(&self, _key: &[u8], fact: &Self::Fact, out: &mut Publish<'_>) {
        self.publish_calls.fetch_add(1, Ordering::Relaxed);
        for item in fact {
            out.push(&item.topic, &item.body);
        }
    }

    fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&(fact.len() as u32).to_le_bytes());
        for item in fact {
            out.extend_from_slice(&(item.topic.len() as u32).to_le_bytes());
            out.extend_from_slice(&item.topic);
            out.extend_from_slice(&(item.body.len() as u32).to_le_bytes());
            out.extend_from_slice(&item.body);
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        fn take_u32(rest: &mut &[u8]) -> Result<usize, CodecError> {
            if rest.len() < 4 {
                return Err(CodecError::new("truncated u32"));
            }
            let (head, tail) = rest.split_at(4);
            *rest = tail;
            let arr: [u8; 4] = head.try_into().map_err(|_| CodecError::new("bad u32"))?;
            Ok(u32::from_le_bytes(arr) as usize)
        }
        fn take_bytes(rest: &mut &[u8]) -> Result<Vec<u8>, CodecError> {
            let len = take_u32(rest)?;
            if rest.len() < len {
                return Err(CodecError::new("truncated bytes"));
            }
            let (head, tail) = rest.split_at(len);
            *rest = tail;
            Ok(head.to_vec())
        }
        let mut rest = bytes;
        let count = take_u32(&mut rest)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let topic = take_bytes(&mut rest)?;
            let body = take_bytes(&mut rest)?;
            out.push(Emit { topic, body });
        }
        if !rest.is_empty() {
            return Err(CodecError::new("trailing bytes"));
        }
        Ok(DecodeOutcome::Value(out))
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

fn emit(topic: &[u8], body: &[u8]) -> Emit {
    Emit {
        topic: topic.to_vec(),
        body: body.to_vec(),
    }
}

fn pos(lsn: u64) -> Position {
    Position {
        partition: 0,
        lsn: Lsn(lsn),
    }
}

type E = Engine<TopicApp, u64, ()>;
type DeliveredItem = (u64, Vec<u8>, Lsn, Fact, Vec<u8>);
type Delivered = Vec<DeliveredItem>;
type ExpectedItem = (Lsn, Fact, Vec<u8>);

fn drain(e: &mut E, out: &mut Delivered) {
    while let Some((token, outcome)) = e.next_outcome() {
        if let Outcome::Push { key, place, body } = outcome {
            out.push((
                token,
                key.to_vec(),
                place.lsn(),
                place.fact(),
                body.to_vec(),
            ));
        }
    }
}

fn settle(e: &mut E) -> Delivered {
    let mut out = Vec::new();
    drain(e, &mut out);
    for _ in 0..500 {
        e.tick();
        drain(e, &mut out);
        if e.is_idle() {
            return out;
        }
    }
    panic!("engine never became idle");
}

fn drive_all(app: &TopicApp, e: &mut E, f: &mut CatchUpFollower<u64>) -> Delivered {
    let mut out = Vec::new();
    for _ in 0..1_000 {
        e.tick();
        drain(e, &mut out);
        while let Some(part) = e.take_catch_up() {
            f.add(part);
        }
        f.step(app, &mut |token, key, place, body| {
            out.push((
                *token,
                key.to_vec(),
                place.lsn(),
                place.fact(),
                body.to_vec(),
            ));
            Delivery::Taken
        });
        while let Some((id, through, how)) = f.take_done() {
            e.caught_up(id, through, how);
        }
        if e.is_idle() && f.is_empty() {
            return out;
        }
    }
    panic!("engine and follower never finished");
}

fn for_token(items: &[DeliveredItem], token: u64) -> Vec<ExpectedItem> {
    items
        .iter()
        .filter(|(t, _, _, _, _)| *t == token)
        .map(|(_, _, lsn, fact, body)| (*lsn, *fact, body.clone()))
        .collect()
}

/// Independent oracle that replays `log` from `Lsn(1)` and selects every item
/// validly published for `wanted_topic` under `rule`.
fn oracle(
    app: &TopicApp,
    log: &MemLog,
    rule: PartitionRule,
    wanted_topic: &[u8],
) -> Vec<ExpectedItem> {
    let mut reader = log.reopen().reader().unwrap();
    let mut expected = Vec::new();
    let mut buf = PublishBuf::new();
    reader
        .read(Lsn(1), 10_000, &mut |lsn, payload| {
            let view = RecordView::parse(payload).unwrap();
            let key_pk = rule.placement_key(view.key);
            let cctx = CodecCtx::new(0, view.key, Position { partition: 0, lsn });
            let fact_count = view.fact_count();
            for (idx, raw) in view.facts().enumerate() {
                let fact_ctx = cctx.with_fact_position(idx as u32, fact_count);
                let DecodeOutcome::Value(fact) = app.decode_fact(raw, &fact_ctx).unwrap() else {
                    panic!("unexpected erased fact");
                };
                let fact_id = Fact::index(idx as u32);
                buf.clear();
                app.publish(view.key, &fact, &mut Publish::new(&mut buf));
                for (topic, body) in buf.iter() {
                    let allowed = match rule {
                        PartitionRule::WholeKey => topic == view.key,
                        _ => {
                            matches!((key_pk, rule.placement_key(topic)), (Ok(a), Ok(b)) if a == b)
                        }
                    };
                    if allowed && topic == wanted_topic {
                        expected.push((lsn, fact_id, body.to_vec()));
                    }
                }
            }
            Ok(())
        })
        .unwrap();
    expected
}

fn open(app: &Arc<TopicApp>, log: &MemLog, rule: PartitionRule) -> E {
    let cfg = EngineConfig {
        durability: Durability::Strict,
        partition_rule: rule,
        ..EngineConfig::default()
    };
    Engine::open(app.clone(), (), Box::new(log.reopen()), None, cfg).unwrap()
}

#[test]
fn prefix_multi_topic_live_and_catch_up_match_log_replay_oracle() {
    let rule = PartitionRule::prefix(b'/', 2).unwrap();
    let app = Arc::new(TopicApp::default());
    let log = MemLog::new();
    let mut e = open(&app, &log, rule);
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]).with_partition_rule(rule);
    assert_eq!(f.partition_rule(), rule);

    // Subscribe live to two topics under placement key `acme/eu` and one under `beta/us`.
    e.subscribe(1, b"acme/eu/orders");
    e.subscribe(2, b"acme/eu/audit");
    e.subscribe(3, b"beta/us/orders");
    settle(&mut e);

    // Record 1: one command on `acme/eu/cmd/1` publishing across both topics,
    // including a silent fact, a single fact emitting to both topics, and two
    // emissions to the same topic in order.
    e.command(
        100,
        &Caller::key(b"acme/eu/cmd/1"),
        None,
        vec![
            vec![
                emit(b"acme/eu/orders", b"o1"),
                emit(b"acme/eu/audit", b"a1"),
            ],
            vec![],
            vec![
                emit(b"acme/eu/orders", b"o2-first"),
                emit(b"acme/eu/orders", b"o2-second"),
            ],
            vec![emit(b"acme/eu/audit", b"a2")],
        ],
    );
    // Record 2: sibling scope on the same partition.
    e.command(
        101,
        &Caller::key(b"beta/us/cmd/1"),
        None,
        vec![vec![
            emit(b"beta/us/orders", b"b1"),
            emit(b"beta/us/audit", b"ba1"),
        ]],
    );
    // Record 3: unsubscribed sibling topic `acme/eu/summary` alongside `acme/eu/orders`.
    e.command(
        102,
        &Caller::key(b"acme/eu/invoice/7"),
        None,
        vec![
            vec![emit(b"acme/eu/orders", b"o3")],
            vec![
                emit(b"acme/eu/summary", b"s1"),
                emit(b"acme/eu/audit", b"a3"),
            ],
            vec![
                emit(b"acme/eu/summary", b"s2"),
                emit(b"acme/eu/orders", b"o4"),
            ],
        ],
    );

    let live = settle(&mut e);
    assert_eq!(e.stats().publish_topic_mismatches, 0);

    for (token, topic) in [
        (1, b"acme/eu/orders".as_slice()),
        (2, b"acme/eu/audit".as_slice()),
        (3, b"beta/us/orders".as_slice()),
    ] {
        let want = oracle(&app, &log, rule, topic);
        assert_eq!(for_token(&live, token), want, "live mismatch for {topic:?}");
    }
    // Check exact push topic tags on live outcomes.
    assert!(
        live.iter()
            .filter(|(t, _, _, _, _)| *t == 1)
            .all(|(_, k, _, _, _)| k == b"acme/eu/orders")
    );
    assert!(
        live.iter()
            .filter(|(t, _, _, _, _)| *t == 2)
            .all(|(_, k, _, _, _)| k == b"acme/eu/audit")
    );

    // Mid-record resume at assigned Lsn(3), fact 0:
    // - `acme/eu/orders` WAS subscribed during Lsn(3) -> served from last_items cache.
    // - `acme/eu/summary` was NOT subscribed during Lsn(3) -> falls through to catch-up
    //   and still delivers fact 1 and fact 2 cleanly.
    e.subscribe_after(10, b"acme/eu/orders", Mark::index(pos(3), 0));
    let cached = settle(&mut e);
    assert!(e.take_catch_up().is_none());
    assert_eq!(
        for_token(&cached, 10),
        vec![(Lsn(3), Fact::index(2), b"o4".to_vec())]
    );

    e.subscribe_after(11, b"acme/eu/summary", Mark::index(pos(3), 0));
    // Full catch-up from Lsn(0) for all topics plus mid-record catch-up from Lsn(1), fact 0.
    e.subscribe_after(20, b"acme/eu/orders", pos(0));
    e.subscribe_after(21, b"acme/eu/audit", pos(0));
    e.subscribe_after(22, b"acme/eu/summary", pos(0));
    e.subscribe_after(23, b"beta/us/orders", pos(0));
    e.subscribe_after(24, b"acme/eu/orders", Mark::index(pos(1), 0));

    let caught = drive_all(&app, &mut e, &mut f);
    assert_eq!(f.publish_topic_mismatches(), 0);
    assert_eq!(
        for_token(&caught, 11),
        vec![
            (Lsn(3), Fact::index(1), b"s1".to_vec()),
            (Lsn(3), Fact::index(2), b"s2".to_vec()),
        ]
    );
    for (token, topic) in [
        (20, b"acme/eu/orders".as_slice()),
        (21, b"acme/eu/audit".as_slice()),
        (22, b"acme/eu/summary".as_slice()),
        (23, b"beta/us/orders".as_slice()),
    ] {
        let want = oracle(&app, &log, rule, topic);
        assert_eq!(
            for_token(&caught, token),
            want,
            "catch-up mismatch for {topic:?}"
        );
    }
    let orders_after_1_0: Vec<_> = oracle(&app, &log, rule, b"acme/eu/orders")
        .into_iter()
        .filter(|(lsn, fact, _)| *lsn > Lsn(1) || (*lsn == Lsn(1) && *fact > Fact::index(0)))
        .collect();
    assert_eq!(for_token(&caught, 24), orders_after_1_0);
}

#[test]
fn two_scopes_on_same_partition_never_deliver_cross_scope_topic_live_or_catch_up() {
    let rule = PartitionRule::prefix(b'/', 2).unwrap();
    let app = Arc::new(TopicApp::default());
    let log = MemLog::new();
    let mut e = open(&app, &log, rule);
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]).with_partition_rule(rule);

    // Subscribe ONLY to other scopes on the same partition (none on `acme/eu`).
    e.subscribe(1, b"acme/us/events");
    e.subscribe(2, b"acme/eu2/events");
    e.subscribe(3, b"acme");
    settle(&mut e);

    let too_long = vec![b'x'; PartitionRule::MAX_PLACEMENT_KEY_LEN + 1];
    e.command(
        10,
        &Caller::key(b"acme/eu/cmd"),
        None,
        vec![vec![
            emit(b"acme/eu/events", b"valid-a"),
            emit(b"acme/us/events", b"leak-us"),
            emit(b"acme/eu2/events", b"leak-prefix"),
            emit(b"acme", b"leak-short"),
            emit(b"", b"leak-empty"),
            emit(b"/acme/eu", b"leak-leading-sep"),
            emit(&too_long, b"leak-too-long"),
        ]],
    );
    let live = settle(&mut e);
    assert!(
        live.is_empty(),
        "no cross-scope or invalid topic may be delivered live: {live:?}"
    );
    assert_eq!(e.stats().publish_topic_mismatches, 6);

    // Catch-up for every target scope plus the valid scope.
    e.subscribe_after(11, b"acme/us/events", pos(0));
    e.subscribe_after(12, b"acme/eu2/events", pos(0));
    e.subscribe_after(13, b"acme", pos(0));
    e.subscribe_after(14, b"acme/eu/events", pos(0));
    let caught = drive_all(&app, &mut e, &mut f);

    assert!(for_token(&caught, 11).is_empty());
    assert!(for_token(&caught, 12).is_empty());
    assert!(for_token(&caught, 13).is_empty());
    assert_eq!(
        for_token(&caught, 14),
        vec![(Lsn(1), Fact::index(0), b"valid-a".to_vec())]
    );
    // Record 1 was decoded once for cohort placement key `acme/eu` and rejected the 6 bad topics.
    assert_eq!(f.publish_topic_mismatches(), 6);
    assert_eq!(f.take_publish_topic_mismatches(), 6);
    assert_eq!(f.take_publish_topic_mismatches(), 0);
    assert_eq!(f.publish_topic_mismatches(), 6);

    e.note_publish_topic_mismatches(6);
    assert_eq!(e.stats().publish_topic_mismatches, 12);
}

#[test]
fn whole_key_refuses_any_topic_other_than_routing_key() {
    let app = Arc::new(TopicApp::default());
    let log = MemLog::new();
    let mut e = open(&app, &log, PartitionRule::WholeKey);
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);

    e.subscribe(1, b"acct-1");
    e.subscribe(2, b"acct-2");
    e.subscribe(3, b"acct-1/sub");
    settle(&mut e);

    e.command(
        10,
        &Caller::key(b"acct-1"),
        None,
        vec![vec![
            emit(b"acct-1", b"ok"),
            emit(b"acct-2", b"wrong-key"),
            emit(b"acct-1/sub", b"wrong-suffix"),
        ]],
    );
    let live = settle(&mut e);
    assert_eq!(
        for_token(&live, 1),
        vec![(Lsn(1), Fact::index(0), b"ok".to_vec())]
    );
    assert!(for_token(&live, 2).is_empty());
    assert!(for_token(&live, 3).is_empty());
    assert_eq!(e.stats().publish_topic_mismatches, 2);

    e.subscribe_after(11, b"acct-1", pos(0));
    e.subscribe_after(12, b"acct-2", pos(0));
    e.subscribe_after(13, b"acct-1/sub", pos(0));
    let caught = drive_all(&app, &mut e, &mut f);
    assert_eq!(
        for_token(&caught, 11),
        vec![(Lsn(1), Fact::index(0), b"ok".to_vec())]
    );
    assert!(for_token(&caught, 12).is_empty());
    assert!(for_token(&caught, 13).is_empty());
    assert_eq!(f.publish_topic_mismatches(), 2);
}

#[test]
fn no_subscriber_and_no_catch_up_skips_publish() {
    let app = Arc::new(TopicApp::default());
    let log = MemLog::new();
    let mut e = open(&app, &log, PartitionRule::prefix(b'/', 1).unwrap());

    e.command(
        1,
        &Caller::key(b"a/cmd"),
        None,
        vec![vec![emit(b"a/t", b"v1"), emit(b"b/t", b"cross")]],
    );
    settle(&mut e);
    assert_eq!(app.publish_calls.load(Ordering::Relaxed), 0);
    assert_eq!(e.stats().publish_topic_mismatches, 0);

    e.subscribe(10, b"a/t");
    settle(&mut e);
    e.unsubscribe(10, b"a/t");
    settle(&mut e);

    e.command(
        2,
        &Caller::key(b"a/cmd"),
        None,
        vec![vec![emit(b"a/t", b"v2")]],
    );
    settle(&mut e);
    assert_eq!(app.publish_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn mid_record_lag_keeps_remaining_items_in_last_record_cache() {
    let rule = PartitionRule::prefix(b'/', 1).unwrap();
    let app = Arc::new(TopicApp::default());
    let log = MemLog::new();
    let cfg = EngineConfig {
        durability: Durability::Strict,
        partition_rule: rule,
        max_pushes: 1,
        ..EngineConfig::default()
    };
    let mut e: E = Engine::open(app.clone(), (), Box::new(log.reopen()), None, cfg).unwrap();
    e.subscribe(1, b"s/a");
    settle(&mut e);

    // Fact 0 fills `max_pushes = 1`; fact 1 lags and removes subscriber 1;
    // fact 2 must still be retained in `last_items` for `s/a`.
    e.command(
        10,
        &Caller::key(b"s/cmd"),
        None,
        vec![
            vec![emit(b"s/a", b"f0")],
            vec![emit(b"s/a", b"f1")],
            vec![emit(b"s/a", b"f2")],
        ],
    );
    let mut first_pushes = Vec::new();
    let mut saw_lagged = false;
    for _ in 0..500 {
        e.tick();
        while let Some((token, outcome)) = e.next_outcome() {
            match outcome {
                Outcome::Push { key, place, body } => {
                    first_pushes.push((
                        token,
                        key.to_vec(),
                        place.lsn(),
                        place.fact(),
                        body.to_vec(),
                    ));
                }
                Outcome::Lagged { .. } if token == 1 => saw_lagged = true,
                _ => {}
            }
        }
        if e.is_idle() {
            break;
        }
    }
    assert!(saw_lagged);
    assert_eq!(
        for_token(&first_pushes, 1),
        vec![(Lsn(1), Fact::index(0), b"f0".to_vec())]
    );

    // Resume at (1, 0) with a higher-push room: needs room for 2 items, so test
    // resuming at (1, 1) (1 remaining item fits `max_pushes = 1`).
    e.subscribe_after(2, b"s/a", Mark::index(pos(1), 1));
    let resumed = settle(&mut e);
    assert!(e.take_catch_up().is_none());
    assert_eq!(
        for_token(&resumed, 2),
        vec![(Lsn(1), Fact::index(2), b"f2".to_vec())]
    );
}

#[test]
fn invalid_subscriber_topic_under_prefix_catches_up_empty() {
    let rule = PartitionRule::prefix(b'/', 1).unwrap();
    let app = Arc::new(TopicApp::default());
    let log = MemLog::new();
    let mut e = open(&app, &log, rule);
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]).with_partition_rule(rule);

    e.command(
        1,
        &Caller::key(b"a/cmd"),
        None,
        vec![vec![emit(b"a/t", b"v1")]],
    );
    settle(&mut e);

    e.subscribe_after(10, b"", pos(0));
    e.subscribe_after(11, b"/leading", pos(0));
    let caught = drive_all(&app, &mut e, &mut f);
    assert!(caught.is_empty());
    assert_eq!(f.publish_topic_mismatches(), 0);
}
