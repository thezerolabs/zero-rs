//! Constant-time subscriber indexing, per-key subscription caps, shared push
//! byte encoding, reusable buffer shrinkage, partition timer bounds, and
//! bounded record encoding.

use std::cell::Cell;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use zero_rs_engine::{Caller, CaughtUp, Engine, EngineConfig, Outcome};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, Lsn, PartitionId,
    Position, Promise, QueryCtx, RefusalCode, Timer, Timestamp,
};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Ledger};

// ---- counted token for subscriber compare checks

thread_local! {
    static TOKEN_EQ_COUNT: Cell<u64> = const { Cell::new(0) };
}

fn reset_eq() {
    TOKEN_EQ_COUNT.with(|c| c.set(0));
}

fn take_eq() -> u64 {
    TOKEN_EQ_COUNT.with(|c| c.replace(0))
}

#[derive(Clone, Copy, Debug)]
struct CountedToken(u64);

impl PartialEq for CountedToken {
    fn eq(&self, other: &CountedToken) -> bool {
        TOKEN_EQ_COUNT.with(|c| c.set(c.get() + 1));
        self.0 == other.0
    }
}

impl Eq for CountedToken {}

impl Hash for CountedToken {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

fn settle<A: App, T: Clone + Eq + Hash>(e: &mut Engine<A, T, ()>) -> Vec<(T, Outcome<A>)> {
    let mut out = Vec::new();
    for _ in 0..1_000 {
        e.tick();
        while let Some(item) = e.next_outcome() {
            out.push(item);
        }
        if e.is_idle() {
            return out;
        }
    }
    panic!("engine did not become idle");
}

fn settle_drop<A: App, T: Clone + Eq + Hash>(e: &mut Engine<A, T, ()>) {
    for _ in 0..1_000 {
        e.tick();
        while e.next_outcome().is_some() {}
        if e.is_idle() {
            return;
        }
    }
    panic!("engine did not become idle");
}

// ---- subscriber index and per-key cap

#[test]
fn hundred_thousand_subscribers_add_and_remove_in_constant_compares() {
    const N: u64 = 100_000;
    let cfg = EngineConfig {
        max_subscriptions: (N as usize) + 16,
        max_subscriptions_per_key: N as usize,
        ..EngineConfig::default()
    };
    let mut e: Engine<Ledger, CountedToken, ()> =
        Engine::open(Arc::new(Ledger), (), Box::new(MemLog::new()), None, cfg).unwrap();

    // First subscriber add and duplicate re-subscribe on the empty key.
    reset_eq();
    e.subscribe(CountedToken(0), b"hot");
    let first_add = take_eq();
    assert!(matches!(
        e.next_outcome(),
        Some((CountedToken(0), Outcome::Subscribed { .. }))
    ));

    reset_eq();
    e.subscribe(CountedToken(0), b"hot");
    let first_dup = take_eq();
    assert!(matches!(
        e.next_outcome(),
        Some((CountedToken(0), Outcome::Subscribed { .. }))
    ));

    // Fill through N - 1, draining each Subscribed answer so `waiting` stays 0.
    for i in 1..N - 1 {
        e.subscribe(CountedToken(i), b"hot");
        let _ = e.next_outcome();
    }

    // Add the 100,000th subscriber and re-subscribe it.
    reset_eq();
    e.subscribe(CountedToken(N - 1), b"hot");
    let last_add = take_eq();
    assert!(matches!(
        e.next_outcome(),
        Some((CountedToken(t), Outcome::Subscribed { .. })) if t == N - 1
    ));

    reset_eq();
    e.subscribe(CountedToken(N - 1), b"hot");
    let last_dup = take_eq();
    assert!(matches!(
        e.next_outcome(),
        Some((CountedToken(t), Outcome::Subscribed { .. })) if t == N - 1
    ));

    assert!(
        last_add <= first_add.saturating_mul(2),
        "add #100,000 took {last_add} compares vs first {first_add}"
    );
    assert!(
        last_dup <= first_dup.saturating_mul(2),
        "dup #100,000 took {last_dup} compares vs first {first_dup}"
    );
    assert_eq!(e.stats().subscriptions, N as usize);

    // Baseline single-subscriber unsubscribe and drop on a solo key.
    e.subscribe(CountedToken(0), b"solo");
    let _ = e.next_outcome();
    reset_eq();
    e.unsubscribe(CountedToken(0), b"solo");
    let first_unsub = take_eq();
    assert!(matches!(
        e.next_outcome(),
        Some((CountedToken(0), Outcome::Unsubscribed))
    ));

    e.subscribe(CountedToken(0), b"solo");
    let _ = e.next_outcome();
    reset_eq();
    assert!(e.drop_subscription(&CountedToken(0), b"solo"));
    let first_drop = take_eq();

    // Remove the last subscriber and a middle subscriber from the 100,000-subscriber key.
    reset_eq();
    e.unsubscribe(CountedToken(N - 1), b"hot");
    let last_unsub = take_eq();
    assert!(matches!(
        e.next_outcome(),
        Some((CountedToken(t), Outcome::Unsubscribed)) if t == N - 1
    ));

    reset_eq();
    assert!(e.drop_subscription(&CountedToken(N / 2), b"hot"));
    let last_drop = take_eq();

    assert!(
        last_unsub <= first_unsub.saturating_mul(2),
        "unsubscribe #100,000 took {last_unsub} compares vs first {first_unsub}"
    );
    assert!(
        last_drop <= first_drop.saturating_mul(2),
        "drop from 99,999 took {last_drop} compares vs first {first_drop}"
    );
    assert_eq!(e.stats().subscriptions, (N - 2) as usize);
}

#[test]
fn per_key_subscription_cap_refuses_and_counts_across_modes() {
    let cfg = EngineConfig {
        max_subscriptions: 100,
        max_subscriptions_per_key: 3,
        ..EngineConfig::default()
    };
    let mut e: Engine<Ledger, u64, ()> =
        Engine::open(Arc::new(Ledger), (), Box::new(MemLog::new()), None, cfg).unwrap();

    e.command(100, &Caller::key(b"k"), None, Command::Deposit(1));
    assert_eq!(settle(&mut e).len(), 1);

    // Durable + Replicated + catching-up share the per-key cap of 3.
    e.subscribe(1, b"k");
    e.subscribe_with(2, b"k", Promise::Replicated);
    e.subscribe_after(3, b"k", Position::default());
    let out = settle(&mut e);
    assert_eq!(out.len(), 3);
    assert!(
        out.iter()
            .all(|(_, o)| matches!(o, Outcome::Subscribed { .. }))
    );

    // Fourth live subscription on the same key is refused and counted.
    e.subscribe(4, b"k");
    let (tok, outcome) = e.next_outcome().expect("refusal comes out immediately");
    assert_eq!(tok, 4);
    let refusal = outcome.refusal().expect("refused at per-key cap");
    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert!(
        refusal.detail.contains("max_subscriptions_per_key"),
        "{refusal:?}"
    );
    assert_eq!(e.stats().key_subscription_refusals, 1);

    // Fourth catching-up subscription on the same key is also refused and counted.
    e.subscribe_after(5, b"k", Position::default());
    let (tok, outcome) = e.next_outcome().expect("refusal comes out immediately");
    assert_eq!(tok, 5);
    let refusal = outcome.refusal().expect("refused at per-key cap");
    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert!(
        refusal.detail.contains("max_subscriptions_per_key"),
        "{refusal:?}"
    );
    assert_eq!(e.stats().key_subscription_refusals, 2);

    // Re-subscribing an existing subscriber stays allowed at the cap.
    e.subscribe(1, b"k");
    assert!(matches!(
        e.next_outcome(),
        Some((1, Outcome::Subscribed { .. }))
    ));

    // Another key is unaffected.
    e.subscribe(4, b"other");
    assert!(matches!(
        e.next_outcome(),
        Some((4, Outcome::Subscribed { .. }))
    ));

    // Dropping one subscriber frees its slot on `b"k"`.
    assert!(e.drop_subscription(&2, b"k"));
    e.subscribe(4, b"k");
    assert!(matches!(
        e.next_outcome(),
        Some((4, Outcome::Subscribed { .. }))
    ));
    assert_eq!(e.stats().key_subscription_refusals, 2);
}

// ---- single encoding and shared bytes per push

struct PubApp {
    publishes: Arc<AtomicUsize>,
    payload_len: usize,
    reply_len: usize,
}

impl App for PubApp {
    type Command = usize;
    type Query = ();
    type Fact = usize;
    type Reply = usize;
    type Answer = ();
    type Rejection = ();
    type State = ();

    fn init(&self, _partition: PartitionId) {}

    fn decide(
        &self,
        _state: &(),
        cmd: &usize,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<usize>,
    ) -> Result<usize, ()> {
        facts.push(*cmd);
        Ok(self.reply_len)
    }

    fn apply(&self, _state: &mut (), _fact: &usize, _ctx: &mut ApplyCtx<'_>) {}

    fn query(&self, _state: &(), _query: &(), _ctx: &QueryCtx<'_>) {}

    fn publish(&self, key: &[u8], fact: &usize, out: &mut zr_core::Publish<'_>) {
        self.publishes.fetch_add(1, Ordering::Relaxed);
        let len = if *fact == 0 { self.payload_len } else { *fact };
        out.write(key, |w| {
            w.fill(0x5A, len);
        });
    }

    fn encode_fact(&self, fact: &usize, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&(*fact as u64).to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<usize>, CodecError> {
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("expected 8 bytes"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr) as usize))
    }

    fn encode_reply(&self, reply: &usize, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.resize(out.len() + *reply, b'r');
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<usize>, CodecError> {
        Ok(DecodeOutcome::Value(bytes.len()))
    }
}

#[test]
fn pushed_item_is_encoded_once_and_bytes_are_shared_by_every_subscriber() {
    let publishes = Arc::new(AtomicUsize::new(0));
    let app = Arc::new(PubApp {
        publishes: Arc::clone(&publishes),
        payload_len: 128,
        reply_len: 0,
    });
    let mut e: Engine<PubApp, u64, ()> = Engine::open(
        app,
        (),
        Box::new(MemLog::new()),
        None,
        EngineConfig::default(),
    )
    .unwrap();

    // Commit one record before anyone subscribes so `subscribe_after(0)` catches up.
    e.command(9_000, &Caller::key(b"topic"), None, 16);
    settle_drop(&mut e);
    assert_eq!(publishes.load(Ordering::Relaxed), 0);

    for t in 0..32u64 {
        e.subscribe(t, b"topic");
    }
    for t in 32..64u64 {
        e.subscribe_with(t, b"topic", Promise::Replicated);
    }
    e.subscribe_after(64, b"topic", Position::default());
    e.subscribe_after(65, b"topic", Position::default());
    settle_drop(&mut e);

    let c1 = e.take_catch_up().expect("first catch-up job");
    let c2 = e.take_catch_up().expect("second catch-up job");

    // Publish one fact while 32 durable, 32 replicated, and 2 catching-up subscribers watch.
    e.command(9_001, &Caller::key(b"topic"), None, 256);
    let out = settle(&mut e);
    assert_eq!(
        publishes.load(Ordering::Relaxed),
        1,
        "item must be encoded once across all subscribers"
    );

    let mut shared_body_ptr = None;
    let mut durable_key_ptr = None;
    let mut durable_order = Vec::new();
    let mut replicated_order = Vec::new();
    for (tok, outcome) in out {
        if let Outcome::Push { key, body, .. } = outcome {
            assert_eq!(body.len(), 256);
            let ptr = body.as_ptr();
            match shared_body_ptr {
                None => shared_body_ptr = Some(ptr),
                Some(first) => assert_eq!(ptr, first, "body bytes must share one allocation"),
            }
            if tok < 32 {
                durable_order.push(tok);
                let kptr = key.as_ptr();
                match durable_key_ptr {
                    None => durable_key_ptr = Some(kptr),
                    Some(first) => assert_eq!(kptr, first, "durable topic key is shared"),
                }
            } else {
                replicated_order.push(tok);
            }
        }
    }
    assert_eq!(durable_order, (0..32).collect::<Vec<_>>());
    assert_eq!(replicated_order, (32..64).collect::<Vec<_>>());

    // Catching-up jobs splice their parked item with the very same backing allocation.
    e.caught_up(c1.id(), Lsn(1), CaughtUp::Done);
    e.caught_up(c2.id(), Lsn(1), CaughtUp::Done);
    let spliced = settle(&mut e);
    let mut spliced_tokens = Vec::new();
    for (tok, outcome) in spliced {
        if let Outcome::Push { body, .. } = outcome {
            assert_eq!(Some(body.as_ptr()), shared_body_ptr);
            spliced_tokens.push(tok);
        }
    }
    assert_eq!(spliced_tokens, vec![64, 65]);
}

// ---- timer count and byte limits

#[test]
fn timer_count_and_byte_limits_refuse_before_writing_and_report_in_stats() {
    let log = MemLog::new();
    let cfg = EngineConfig {
        max_timers: 3,
        max_timer_bytes: 20,
        ..EngineConfig::default()
    };
    let mut e: Engine<Ledger, u64, ()> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        cfg.clone(),
    )
    .unwrap();
    e.set_time(Timestamp(1_000));

    let s = e.stats();
    assert_eq!(
        (s.timers, s.max_timers, s.max_timer_bytes, s.timer_refusals),
        (0, 3, 20, 0)
    );

    // Fill all 3 timer slots right at the 20-byte limit (`b"acct"` = 4 + 16 = 20).
    for id in 1..=3u64 {
        e.command(
            id,
            &Caller::key(b"acct"),
            None,
            Command::Remind {
                id,
                after: 100 * id,
                note: vec![b'n'; 16],
            },
        );
    }
    let out = settle(&mut e);
    assert_eq!(out.len(), 3);
    assert!(
        out.iter()
            .all(|(_, o)| matches!(o, Outcome::Accepted { .. }))
    );
    assert_eq!(e.stats().timers, 3);
    assert_eq!(log.payloads().len(), 3);

    // Timer one past `max_timers` is refused with named reason and nothing is written.
    e.command(
        4,
        &Caller::key(b"acct"),
        None,
        Command::Remind {
            id: 4,
            after: 500,
            note: b"hi".to_vec(),
        },
    );
    let out = settle(&mut e);
    assert_eq!(out.len(), 1);
    let refusal = out[0].1.refusal().expect("4th timer refused");
    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert!(refusal.detail.contains("timers"), "{refusal:?}");
    assert_eq!(e.assigned(), Lsn(3));
    assert_eq!(log.payloads().len(), 3);
    assert!(!e.is_poisoned());
    assert!(!e.is_stopped());
    let s = e.stats();
    assert_eq!((s.timers, s.max_timers, s.timer_refusals), (3, 3, 1));

    // Replacing an existing timer within the byte limit succeeds at the count limit.
    e.command(
        5,
        &Caller::key(b"acct"),
        None,
        Command::Remind {
            id: 1,
            after: 100,
            note: b"again".to_vec(),
        },
    );
    let out = settle(&mut e);
    assert!(matches!(out[0].1, Outcome::Accepted { .. }));
    assert_eq!(e.stats().timers, 3);

    // One byte past `max_timer_bytes` (4 + 17 = 21 > 20) is refused even on replacement.
    e.command(
        6,
        &Caller::key(b"acct"),
        None,
        Command::Remind {
            id: 1,
            after: 100,
            note: vec![b'x'; 17],
        },
    );
    let out = settle(&mut e);
    let refusal = out[0].1.refusal().expect("oversize timer refused");
    assert_eq!(refusal.code, RefusalCode::TooLarge);
    assert!(refusal.detail.contains("timer bytes"), "{refusal:?}");
    assert_eq!(e.assigned(), Lsn(4));
    assert_eq!(log.payloads().len(), 4);
    assert!(!e.is_poisoned());
    assert_eq!(e.stats().timer_refusals, 2);

    // Firing timer 1 (`note = "again"`) re-arms timer 1 while at `max_timers` (3).
    e.set_time(Timestamp(1_100));
    settle_drop(&mut e);
    let s = e.stats();
    assert_eq!((s.timers, s.timers_fired, s.timers_dropped), (3, 1, 0));

    // Cancelling timer 2 frees a slot for timer 4.
    e.command(7, &Caller::key(b"acct"), None, Command::Forget { id: 2 });
    settle_drop(&mut e);
    assert_eq!(e.stats().timers, 2);

    // Strict durability: when slot 3 is filled by an undurable write, slot 4's refusal waits.
    log.hold(true);
    e.command(
        8,
        &Caller::key(b"acct"),
        None,
        Command::Remind {
            id: 4,
            after: 500,
            note: b"ok".to_vec(),
        },
    );
    e.command(
        9,
        &Caller::key(b"acct"),
        None,
        Command::Remind {
            id: 5,
            after: 600,
            note: b"no".to_vec(),
        },
    );
    e.tick();
    assert!(
        e.next_outcome().is_none(),
        "refusal depending on undurable timer count must wait for durability"
    );
    log.hold(false);
    let out = settle(&mut e);
    assert_eq!(out.len(), 2);
    assert!(matches!(out[0], (8, Outcome::Accepted { .. })));
    assert_eq!(out[1].0, 9);
    assert_eq!(out[1].1.refusal().unwrap().code, RefusalCode::Overloaded);
    assert_eq!(e.stats().timers, 3);
    assert_eq!(e.stats().timer_refusals, 3);

    // Reopening with lower limits still replays all 3 durable timers; new ones are refused,
    // while replacing an existing one within the new byte limit is allowed.
    let tight = EngineConfig {
        max_timers: 1,
        max_timer_bytes: 5,
        ..EngineConfig::default()
    };
    let mut reopened: Engine<Ledger, u64, ()> =
        Engine::open(Arc::new(Ledger), (), Box::new(log.reopen()), None, tight).unwrap();
    let s = reopened.stats();
    assert_eq!((s.timers, s.max_timers, s.max_timer_bytes), (3, 1, 5));

    reopened.command(
        10,
        &Caller::key(b"a"),
        None,
        Command::Remind {
            id: 99,
            after: 10,
            note: b"x".to_vec(),
        },
    );
    assert_eq!(
        settle(&mut reopened)[0].1.refusal().unwrap().code,
        RefusalCode::Overloaded
    );
    reopened.command(
        11,
        &Caller::key(b"a"),
        None,
        Command::Remind {
            id: 4,
            after: 10,
            note: b"1234".to_vec(),
        },
    );
    assert!(matches!(
        settle(&mut reopened)[0].1,
        Outcome::Accepted { .. }
    ));
}

/// Application that sets timers directly inside `apply` without overriding
/// `App::apply_timers`. With `rearm`, a timer's command sets timer `id + 100`
/// with a payload of that many bytes.
#[derive(Default)]
struct UndeclaredTimers {
    rearm: Option<usize>,
}

impl App for UndeclaredTimers {
    type Command = (u64, usize);
    type Query = ();
    type Fact = (u64, usize);
    type Reply = ();
    type Answer = u64;
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        _state: &u64,
        cmd: &(u64, usize),
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<(u64, usize)>,
    ) -> Result<(), ()> {
        facts.push(*cmd);
        Ok(())
    }

    fn apply(&self, state: &mut u64, fact: &(u64, usize), ctx: &mut ApplyCtx<'_>) {
        *state += 1;
        ctx.timers.set(Timer::new(
            fact.0,
            Timestamp(1_000 + fact.0),
            ctx.key.to_vec(),
            vec![b'p'; fact.1],
        ));
    }

    fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
    }

    fn on_timer(&self, _state: &u64, timer: &Timer) -> Option<(u64, usize)> {
        self.rearm.map(|len| (timer.id + 100, len))
    }

    fn encode_fact(&self, fact: &(u64, usize), _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.0.to_le_bytes());
        out.extend_from_slice(&(fact.1 as u64).to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<(u64, usize)>, CodecError> {
        if bytes.len() != 16 {
            return Err(CodecError::new("expected 16 bytes"));
        }
        let id = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        let len = u64::from_le_bytes(bytes[8..16].try_into().unwrap()) as usize;
        Ok(DecodeOutcome::Value((id, len)))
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
fn undeclared_timers_in_apply_are_still_enforced() {
    let log = MemLog::new();
    let cfg = EngineConfig {
        max_timers: 2,
        max_timer_bytes: 16,
        ..EngineConfig::default()
    };
    let mut e: Engine<UndeclaredTimers, u64, ()> = Engine::open(
        Arc::new(UndeclaredTimers::default()),
        (),
        Box::new(log.reopen()),
        None,
        cfg.clone(),
    )
    .unwrap();

    // Offer 3 timers in one batch before ticking: first 2 succeed, 3rd breaches count.
    e.command(1, &Caller::key(b"k"), None, (1, 4));
    e.command(2, &Caller::key(b"k"), None, (2, 4));
    e.command(3, &Caller::key(b"k"), None, (3, 4));
    let out = settle(&mut e);
    assert_eq!(out.len(), 3);
    assert!(matches!(out[0], (1, Outcome::Accepted { .. })));
    assert!(matches!(out[1], (2, Outcome::Accepted { .. })));
    let refusal = out[2].1.refusal().expect("3rd undeclared timer refused");
    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert!(refusal.detail.contains("timers"), "{refusal:?}");
    assert_eq!(log.payloads().len(), 2);
    assert_eq!(e.stats().timers, 2);
    assert_eq!(e.stats().max_timers, 2);
    assert_eq!(e.stats().timer_refusals, 1);
    assert!(e.is_poisoned());

    // Subsequent commands are refused Stopped rather than exposing half-applied state.
    e.command(4, &Caller::key(b"k"), None, (4, 1));
    let (_, outcome) = e.next_outcome().expect("immediate Stopped refusal");
    assert_eq!(outcome.refusal().unwrap().code, RefusalCode::Stopped);

    // Byte limit is also enforced for undeclared timers.
    let log2 = MemLog::new();
    let mut e2: Engine<UndeclaredTimers, u64, ()> = Engine::open(
        Arc::new(UndeclaredTimers::default()),
        (),
        Box::new(log2.reopen()),
        None,
        cfg,
    )
    .unwrap();
    e2.command(1, &Caller::key(b"kk"), None, (1, 15));
    let out = settle(&mut e2);
    let refusal = out[0]
        .1
        .refusal()
        .expect("oversize undeclared timer refused");
    assert_eq!(refusal.code, RefusalCode::TooLarge);
    assert!(refusal.detail.contains("timer bytes"), "{refusal:?}");
    assert!(log2.payloads().is_empty());
    assert_eq!(e2.stats().timers, 0);
    assert_eq!(e2.stats().timer_refusals, 1);
}

/// A breach of a timer limit by timers `apply` did not declare leaves the
/// state with part of the record: the engine stops, naming the breach, once
/// the records before it are durable. It gives no due time, though its
/// timers are overdue, and refuses everything after with the reason.
#[test]
fn an_undeclared_timer_breach_stops_the_engine() {
    let log = MemLog::new();
    let cfg = EngineConfig {
        max_timers: 2,
        max_timer_bytes: 16,
        ..EngineConfig::default()
    };
    let mut e: Engine<UndeclaredTimers, u64, ()> = Engine::open(
        Arc::new(UndeclaredTimers::default()),
        (),
        Box::new(log.reopen()),
        None,
        cfg,
    )
    .unwrap();
    e.command(1, &Caller::key(b"k"), None, (1, 4));
    e.command(2, &Caller::key(b"k"), None, (2, 4));
    e.command(3, &Caller::key(b"k"), None, (3, 4));
    let out = settle(&mut e);
    // The two before the breach are durable and answered as they are.
    assert!(matches!(out[0], (1, Outcome::Accepted { .. })), "{out:?}");
    assert!(matches!(out[1], (2, Outcome::Accepted { .. })), "{out:?}");
    assert_eq!(
        out[2].1.refusal().map(|r| r.code),
        Some(RefusalCode::Overloaded)
    );
    assert_eq!(log.payloads().len(), 2);

    assert!(e.is_stopped(), "{:?}", e.stats());
    let reason = e.stop_reason().expect("a reason").to_string();
    assert!(reason.contains("limit of timers"), "{reason}");
    assert!(e.stats().stopped);
    e.set_time(Timestamp(1_000_000));
    assert_eq!(e.next_timer(), None, "a stopped engine has nothing due");

    e.command(4, &Caller::key(b"k"), None, (4, 1));
    let (_, outcome) = e.next_outcome().expect("an immediate refusal");
    let refusal = outcome.refusal().expect("refused");
    assert_eq!(refusal.code, RefusalCode::Stopped);
    assert_eq!(refusal.detail, reason);
    assert!(e.stamp().is_err());
    assert!(e.system(1, &[(&b"x"[..], Timestamp(u64::MAX))]).is_err());
    assert_eq!(log.payloads().len(), 2, "nothing more was written");
}

/// A timer whose command breaks a timer limit with a timer `apply` did not
/// declare is recorded as fired with nothing else before the engine stops,
/// so the partition opened again from its log comes back without it, and
/// stays up.
#[test]
fn a_timer_whose_command_breaks_an_undeclared_limit_fires_once() {
    let log = MemLog::new();
    let cfg = EngineConfig {
        max_timers: 8,
        max_timer_bytes: 16,
        ..EngineConfig::default()
    };
    let app = Arc::new(UndeclaredTimers { rearm: Some(64) });
    let mut e: Engine<UndeclaredTimers, u64, ()> = Engine::open(
        Arc::clone(&app),
        (),
        Box::new(log.reopen()),
        None,
        cfg.clone(),
    )
    .unwrap();
    e.command(1, &Caller::key(b"k"), None, (1, 4));
    let out = settle(&mut e);
    assert!(
        matches!(out[..], [(1, Outcome::Accepted { .. })]),
        "{out:?}"
    );
    assert_eq!(e.stats().timers, 1);

    // The timer is due: its command sets one of 64 bytes past the limit.
    e.set_time(Timestamp(10_000));
    settle(&mut e);
    assert!(e.is_stopped(), "{:?}", e.stats());
    let reason = e.stop_reason().expect("a reason").to_string();
    assert!(reason.contains("limit of timer bytes"), "{reason}");
    let s = e.stats();
    assert_eq!((s.timers_fired, s.timers_dropped), (1, 1), "{s:?}");
    assert_eq!(
        log.payloads().len(),
        2,
        "the timer's bare record is written"
    );

    // Opened again from the log: the timer has fired, and the partition
    // serves.
    for _ in 0..2 {
        let mut e: Engine<UndeclaredTimers, u64, ()> = Engine::open(
            Arc::clone(&app),
            (),
            Box::new(log.reopen()),
            None,
            cfg.clone(),
        )
        .unwrap();
        assert_eq!(e.stats().timers, 0);
        assert_eq!(*e.state(), 1, "the bare record applied nothing");
        e.set_time(Timestamp(20_000));
        settle(&mut e);
        assert!(!e.is_stopped() && !e.is_poisoned(), "{:?}", e.stop_reason());
        assert_eq!(e.next_timer(), None);
    }
    // A command after it is taken, and its timer fires, with no command.
    let mut e: Engine<UndeclaredTimers, u64, ()> = Engine::open(
        Arc::new(UndeclaredTimers::default()),
        (),
        Box::new(log.reopen()),
        None,
        cfg,
    )
    .unwrap();
    e.set_time(Timestamp(20_000));
    e.command(2, &Caller::key(b"k"), None, (2, 4));
    let out = settle(&mut e);
    assert!(
        matches!(out[..], [(2, Outcome::Accepted { .. })]),
        "{out:?}"
    );
    assert!(!e.is_stopped());
    assert_eq!(e.stats().timers, 0);
}

// ---- bounded record encoding

struct MultiFactApp {
    encode_calls: Arc<AtomicUsize>,
    encoded_bytes: Arc<AtomicUsize>,
}

struct MultiCmd {
    fact_sizes: Vec<usize>,
    reply_size: usize,
}

impl App for MultiFactApp {
    type Command = MultiCmd;
    type Query = ();
    type Fact = usize;
    type Reply = usize;
    type Answer = ();
    type Rejection = ();
    type State = ();

    fn init(&self, _partition: PartitionId) {}

    fn decide(
        &self,
        _state: &(),
        cmd: &MultiCmd,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<usize>,
    ) -> Result<usize, ()> {
        facts.extend_from_slice(&cmd.fact_sizes);
        Ok(cmd.reply_size)
    }

    fn apply(&self, _state: &mut (), _fact: &usize, _ctx: &mut ApplyCtx<'_>) {}

    fn query(&self, _state: &(), _query: &(), _ctx: &QueryCtx<'_>) {}

    fn encode_fact(&self, len: &usize, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        self.encode_calls.fetch_add(1, Ordering::Relaxed);
        self.encoded_bytes.fetch_add(*len, Ordering::Relaxed);
        out.resize(out.len() + *len, 0xCC);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<usize>, CodecError> {
        Ok(DecodeOutcome::Value(bytes.len()))
    }

    fn encode_reply(&self, len: &usize, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.resize(out.len() + *len, 0xDD);
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<usize>, CodecError> {
        Ok(DecodeOutcome::Value(bytes.len()))
    }
}

#[test]
fn record_encoding_stops_at_the_limit() {
    const LIMIT: usize = 512;
    let calls = Arc::new(AtomicUsize::new(0));
    let bytes = Arc::new(AtomicUsize::new(0));
    let app = Arc::new(MultiFactApp {
        encode_calls: Arc::clone(&calls),
        encoded_bytes: Arc::clone(&bytes),
    });
    let log = MemLog::with_max_batch(LIMIT);
    let mut e: Engine<MultiFactApp, u64, ()> = Engine::open(
        app,
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();

    // 16 facts of 64 bytes each (1,024 bytes total > 512): stops on first fact over limit.
    e.command(
        1,
        &Caller::key(b"k"),
        None,
        MultiCmd {
            fact_sizes: vec![64; 16],
            reply_size: 0,
        },
    );
    let out = settle(&mut e);
    assert_eq!(out[0].1.refusal().unwrap().code, RefusalCode::TooLarge);
    assert_eq!(e.assigned(), Lsn(0));
    assert!(log.payloads().is_empty());
    let used_calls = calls.swap(0, Ordering::Relaxed);
    let used_bytes = bytes.swap(0, Ordering::Relaxed);
    assert!(
        used_calls < 16 && used_bytes <= LIMIT + 64,
        "encoded {used_calls} facts ({used_bytes} bytes) against limit {LIMIT}"
    );

    // 100 facts of 64 bytes each: remaining length prefixes trigger early stop after 2 facts.
    e.command(
        2,
        &Caller::key(b"k"),
        None,
        MultiCmd {
            fact_sizes: vec![64; 100],
            reply_size: 0,
        },
    );
    let out = settle(&mut e);
    assert_eq!(out[0].1.refusal().unwrap().code, RefusalCode::TooLarge);
    let used_calls = calls.swap(0, Ordering::Relaxed);
    let used_bytes = bytes.swap(0, Ordering::Relaxed);
    assert!(
        used_calls <= 3 && used_bytes <= LIMIT,
        "encoded {used_calls} facts ({used_bytes} bytes) against limit {LIMIT}"
    );

    // 200 empty facts (200 * 4 = 800 bytes of tags > 512): refused with zero facts encoded.
    e.command(
        3,
        &Caller::key(b"k"),
        None,
        MultiCmd {
            fact_sizes: vec![0; 200],
            reply_size: 0,
        },
    );
    let out = settle(&mut e);
    assert_eq!(out[0].1.refusal().unwrap().code, RefusalCode::TooLarge);
    assert_eq!(calls.swap(0, Ordering::Relaxed), 0);
    assert_eq!(bytes.swap(0, Ordering::Relaxed), 0);

    // Oversize reply (> 512) with an idempotency key: refused with zero facts encoded.
    e.command(
        4,
        &Caller::key(b"k"),
        Some(IdemKey(1)),
        MultiCmd {
            fact_sizes: vec![64; 4],
            reply_size: 600,
        },
    );
    let out = settle(&mut e);
    assert_eq!(out[0].1.refusal().unwrap().code, RefusalCode::TooLarge);
    assert_eq!(calls.swap(0, Ordering::Relaxed), 0);
    assert_eq!(bytes.swap(0, Ordering::Relaxed), 0);
    assert_eq!(e.assigned(), Lsn(0));
    assert!(log.payloads().is_empty());

    // Exact tight boundary: when earlier facts consume the remaining room, the trailing
    // fact is never handed to `encode_fact`.
    let small_log = MemLog::with_max_batch(100);
    let mut small: Engine<MultiFactApp, u64, ()> = Engine::open(
        Arc::new(MultiFactApp {
            encode_calls: Arc::clone(&calls),
            encoded_bytes: Arc::clone(&bytes),
        }),
        (),
        Box::new(small_log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    small.command(
        5,
        &Caller::key(b"k"),
        None,
        MultiCmd {
            fact_sizes: vec![35, 36, 1],
            reply_size: 0,
        },
    );
    let out = settle(&mut small);
    assert_eq!(out[0].1.refusal().unwrap().code, RefusalCode::TooLarge);
    assert_eq!(calls.swap(0, Ordering::Relaxed), 2);
    assert_eq!(bytes.swap(0, Ordering::Relaxed), 71);
    assert!(small_log.payloads().is_empty());
}

#[derive(Clone, Debug)]
enum SpawnTimerCmd {
    Arm { id: u64, due: u64, mode: u8 },
    Cancel { id: u64 },
    FromTimer { id: u64, mode: u8 },
}

#[derive(Clone, Debug)]
enum SpawnTimerFact {
    Arm {
        id: u64,
        due: u64,
        mode: u8,
    },
    Cancel {
        id: u64,
    },
    SpawnTwo {
        a: u64,
        b: u64,
        due: u64,
    },
    SpawnOversized {
        id: u64,
        due: u64,
        payload_len: usize,
    },
    OneShotDone {
        id: u64,
    },
}

struct SpawnTimerApp {
    specs: Vec<zr_core::TableSpec>,
}

impl App for SpawnTimerApp {
    type State = Vec<u64>;
    type Command = SpawnTimerCmd;
    type Fact = SpawnTimerFact;
    type Reply = usize;
    type Query = ();
    type Answer = Vec<u64>;
    type Rejection = &'static str;

    fn tables(&self) -> &[zr_core::TableSpec] {
        &self.specs
    }

    fn init(&self, _partition: PartitionId) -> Self::State {
        Vec::new()
    }

    fn on_timer(&self, _state: &Self::State, timer: &Timer) -> Option<Self::Command> {
        let mode = timer.payload.first().copied().unwrap_or(0);
        Some(SpawnTimerCmd::FromTimer { id: timer.id, mode })
    }

    fn decide(
        &self,
        _state: &Self::State,
        cmd: &Self::Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        match *cmd {
            SpawnTimerCmd::Arm { id, due, mode } => {
                facts.push(SpawnTimerFact::Arm { id, due, mode });
                Ok(1)
            }
            SpawnTimerCmd::Cancel { id } => {
                facts.push(SpawnTimerFact::Cancel { id });
                Ok(0)
            }
            SpawnTimerCmd::FromTimer { id, mode } => {
                match mode {
                    // Mode 1: re-arm `id` AND arm `id + 100` (2 live timers after firing `id`).
                    1 => facts.push(SpawnTimerFact::SpawnTwo {
                        a: id,
                        b: id + 100,
                        due: ctx.now.0 + 10_000_000_000,
                    }),
                    // Mode 2: arm a timer whose bytes exceed `max_timer_bytes` (D72 drop).
                    2 => facts.push(SpawnTimerFact::SpawnOversized {
                        id,
                        due: ctx.now.0 + 10_000_000_000,
                        payload_len: 64,
                    }),
                    // Mode 0: one-shot timer that records completion and arms nothing.
                    _ => facts.push(SpawnTimerFact::OneShotDone { id }),
                }
                Ok(1)
            }
        }
    }

    fn apply_timers(&self, fact: &Self::Fact, key: &[u8], plan: &mut zr_core::TimerPlan) {
        match *fact {
            SpawnTimerFact::Arm { id, .. } => plan.set(id, key.len(), 1),
            SpawnTimerFact::Cancel { id } => plan.cancel(id),
            SpawnTimerFact::SpawnTwo { a, b, .. } => {
                plan.set(a, key.len(), 1);
                plan.set(b, key.len(), 1);
            }
            SpawnTimerFact::SpawnOversized {
                id, payload_len, ..
            } => {
                plan.set(id, key.len(), payload_len);
            }
            SpawnTimerFact::OneShotDone { .. } => {}
        }
    }

    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
        match *fact {
            SpawnTimerFact::Arm { id, due, mode } => {
                ctx.timers
                    .set(Timer::new(id, Timestamp(due), ctx.key.to_vec(), vec![mode]));
            }
            SpawnTimerFact::Cancel { id } => {
                ctx.timers.cancel(id);
            }
            SpawnTimerFact::SpawnTwo { a, b, due } => {
                state.push(a);
                ctx.timers
                    .set(Timer::new(a, Timestamp(due), ctx.key.to_vec(), vec![0]));
                ctx.timers
                    .set(Timer::new(b, Timestamp(due), ctx.key.to_vec(), vec![0]));
            }
            SpawnTimerFact::SpawnOversized {
                id,
                due,
                payload_len,
            } => {
                state.push(id);
                ctx.timers.set(Timer::new(
                    id,
                    Timestamp(due),
                    ctx.key.to_vec(),
                    vec![b'x'; payload_len],
                ));
            }
            SpawnTimerFact::OneShotDone { id } => {
                state.push(id);
            }
        }
    }

    fn query(&self, state: &Self::State, (): &(), _ctx: &QueryCtx<'_>) -> Self::Answer {
        state.clone()
    }

    fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match *fact {
            SpawnTimerFact::Arm { id, due, mode } => {
                out.push(1);
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&due.to_le_bytes());
                out.push(mode);
            }
            SpawnTimerFact::Cancel { id } => {
                out.push(2);
                out.extend_from_slice(&id.to_le_bytes());
            }
            SpawnTimerFact::SpawnTwo { a, b, due } => {
                out.push(3);
                out.extend_from_slice(&a.to_le_bytes());
                out.extend_from_slice(&b.to_le_bytes());
                out.extend_from_slice(&due.to_le_bytes());
            }
            SpawnTimerFact::SpawnOversized {
                id,
                due,
                payload_len,
            } => {
                out.push(4);
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&due.to_le_bytes());
                out.extend_from_slice(&(payload_len as u32).to_le_bytes());
            }
            SpawnTimerFact::OneShotDone { id } => {
                out.push(5);
                out.extend_from_slice(&id.to_le_bytes());
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| CodecError::new("empty fact"))?;
        match tag {
            1 if rest.len() == 17 => Ok(DecodeOutcome::Value(SpawnTimerFact::Arm {
                id: u64::from_le_bytes(rest[0..8].try_into().unwrap()),
                due: u64::from_le_bytes(rest[8..16].try_into().unwrap()),
                mode: rest[16],
            })),
            2 if rest.len() == 8 => Ok(DecodeOutcome::Value(SpawnTimerFact::Cancel {
                id: u64::from_le_bytes(rest.try_into().unwrap()),
            })),
            3 if rest.len() == 24 => Ok(DecodeOutcome::Value(SpawnTimerFact::SpawnTwo {
                a: u64::from_le_bytes(rest[0..8].try_into().unwrap()),
                b: u64::from_le_bytes(rest[8..16].try_into().unwrap()),
                due: u64::from_le_bytes(rest[16..24].try_into().unwrap()),
            })),
            4 if rest.len() == 20 => Ok(DecodeOutcome::Value(SpawnTimerFact::SpawnOversized {
                id: u64::from_le_bytes(rest[0..8].try_into().unwrap()),
                due: u64::from_le_bytes(rest[8..16].try_into().unwrap()),
                payload_len: u32::from_le_bytes(rest[16..20].try_into().unwrap()) as usize,
            })),
            5 if rest.len() == 8 => Ok(DecodeOutcome::Value(SpawnTimerFact::OneShotDone {
                id: u64::from_le_bytes(rest.try_into().unwrap()),
            })),
            _ => Err(CodecError::new("bad SpawnTimerFact")),
        }
    }

    fn encode_reply(&self, reply: &usize, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&(*reply as u64).to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<usize>, CodecError> {
        if bytes.len() != 8 {
            return Err(CodecError::new("bad reply"));
        }
        Ok(DecodeOutcome::Value(
            u64::from_le_bytes(bytes.try_into().unwrap()) as usize,
        ))
    }
}

#[test]
fn due_timer_refused_by_max_timers_stays_due_without_dropping_and_fires_once_room_opens() {
    for with_tables in [false, true] {
        let specs = if with_tables {
            vec![zr_core::TableSpec::records(zr_core::TableId(1), "items").point_only()]
        } else {
            Vec::new()
        };
        let log = MemLog::new();
        let cfg = EngineConfig {
            max_timers: 2,
            max_timer_bytes: 32,
            timer_retry_ms: 50,
            ..EngineConfig::default()
        };
        let mut e: Engine<SpawnTimerApp, u64, ()> = Engine::open(
            Arc::new(SpawnTimerApp { specs }),
            (),
            Box::new(log.reopen()),
            None,
            cfg,
        )
        .unwrap();
        e.set_time(Timestamp(1_000));

        // Fill `max_timers = 2`: timer 1 (due 2_000, mode 1 spawns two timers) and
        // timer 2 (due 9_000_000_000, parked far in the future).
        e.command(
            1,
            &Caller::key(b"k1"),
            None,
            SpawnTimerCmd::Arm {
                id: 1,
                due: 2_000,
                mode: 1,
            },
        );
        e.command(
            2,
            &Caller::key(b"k2"),
            None,
            SpawnTimerCmd::Arm {
                id: 2,
                due: 9_000_000_000,
                mode: 0,
            },
        );
        let out = settle(&mut e);
        assert_eq!(out.len(), 2);
        assert_eq!(e.stats().timers, 2);

        // Advance to `t = 2_000`: timer 1 is due, its plan needs 2 slots (1 replacement +
        // 1 new = 3 > max_timers=2). It MUST stay due with `timers_dropped == 0`, enter
        // backoff (`timer_retries == 1`), and NOT spin on subsequent ticks before backoff.
        e.set_time(Timestamp(2_000));
        settle_drop(&mut e);
        let s = e.stats();
        assert_eq!(
            (
                s.timers,
                s.timers_fired,
                s.timers_dropped,
                s.timer_refusals,
                s.timer_retries
            ),
            (2, 0, 0, 1, 1),
            "with_tables={with_tables}: due timer at max_timers must stay due and not drop: {s:?}"
        );
        assert_eq!(
            e.next_timer(),
            Some(Timestamp(2_000 + 50_000_000)),
            "with_tables={with_tables}: next_timer must reflect timer_retry_ms backoff"
        );
        // Repeated ticks before `timer_retry_ms` and without room opening must NOT spin.
        e.set_time(Timestamp(3_000));
        settle_drop(&mut e);
        assert_eq!(e.stats().timer_refusals, 1);
        assert_eq!(e.stats().timer_retries, 1);

        // Cancelling timer 2 drops `timers.len()` below the floor (`1 < 2`), so timer 1
        // fires IMMEDIATELY on the very next turn (even at `t = 4_000`, well before the
        // 50 ms retry backoff expires!) and applies its facts!
        e.set_time(Timestamp(4_000));
        e.command(
            3,
            &Caller::key(b"k2"),
            None,
            SpawnTimerCmd::Cancel { id: 2 },
        );
        settle_drop(&mut e);
        let s = e.stats();
        assert_eq!(
            (s.timers, s.timers_fired, s.timers_dropped),
            (2, 1, 0),
            "with_tables={with_tables}: timer 1 must fire as soon as timer 2 cancels: {s:?}"
        );
        e.query(4, &Caller::key(b"k1"), None, ());
        let q = settle(&mut e);
        assert!(matches!(&q[0].1, Outcome::Answer { answer, .. } if answer == &vec![1]));

        // Head-of-line non-blocking check: cancel 1 & 101, then arm timer 10 (due 10_000,
        // mode 1 spawns two) and timer 20 (due 10_000, mode 0 one-shot frees its slot).
        // Even though timer 10 is ordered ahead of timer 20 (`(10_000, 10) < (10_000, 20)`),
        // timer 10's count refusal must NOT block timer 20, and once timer 20 fires,
        // timer 10 fires too!
        e.command(
            5,
            &Caller::key(b"k1"),
            None,
            SpawnTimerCmd::Cancel { id: 1 },
        );
        e.command(
            6,
            &Caller::key(b"k1"),
            None,
            SpawnTimerCmd::Cancel { id: 101 },
        );
        settle_drop(&mut e);
        assert_eq!(e.stats().timers, 0);

        e.command(
            7,
            &Caller::key(b"k1"),
            None,
            SpawnTimerCmd::Arm {
                id: 10,
                due: 10_000,
                mode: 1,
            },
        );
        e.command(
            8,
            &Caller::key(b"k2"),
            None,
            SpawnTimerCmd::Arm {
                id: 20,
                due: 10_000,
                mode: 0,
            },
        );
        settle_drop(&mut e);
        assert_eq!(e.stats().timers, 2);

        e.set_time(Timestamp(10_000));
        settle_drop(&mut e);
        let s = e.stats();
        assert_eq!(
            (s.timers, s.timers_fired, s.timers_dropped),
            (2, 3, 0),
            "with_tables={with_tables}: timer 20 must fire past timer 10 and unblock timer 10: {s:?}"
        );
        e.query(9, &Caller::key(b"k1"), None, ());
        let q = settle(&mut e);
        assert!(matches!(&q[0].1, Outcome::Answer { answer, .. } if answer == &vec![1, 20, 10]));

        // Contrast: a due timer whose plan exceeds `max_timer_bytes` (mode 2) IS permanently
        // unwriteable and continues to be recorded as fired with no facts (`timers_dropped == 1`, D72).
        e.command(
            10,
            &Caller::key(b"k1"),
            None,
            SpawnTimerCmd::Cancel { id: 10 },
        );
        e.command(
            11,
            &Caller::key(b"k1"),
            None,
            SpawnTimerCmd::Cancel { id: 110 },
        );
        e.command(
            12,
            &Caller::key(b"k1"),
            None,
            SpawnTimerCmd::Arm {
                id: 30,
                due: 20_000,
                mode: 2,
            },
        );
        settle_drop(&mut e);
        e.set_time(Timestamp(20_000));
        settle_drop(&mut e);
        let s = e.stats();
        assert_eq!(
            (s.timers, s.timers_dropped),
            (0, 1),
            "with_tables={with_tables}: oversized timer bytes must still drop per D72: {s:?}"
        );
    }
}
