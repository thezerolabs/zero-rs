//! What an engine does once its application, or a hook, has panicked inside
//! it: it is poisoned, and whatever it is given from then on is refused by
//! name, whether or not its driver halts it. A query that panics changed
//! nothing, and is refused alone.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use zr_base::{HlcTimestamp, NamespaceId, NodeId};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Hooks, KeyRange, LogError, Lsn,
    NotLoaded, PartitionId, Promise, QueryCtx, Refusal, RefusalCode, StateVersion, StoreError,
    TableId, Timestamp,
};
use zr_testkit::MemLog;

use zero_rs_engine::{
    BoundedObserverTap, Caller, CaughtUp, CausalCommand, CausalEnvelope, CommandMeta, Core, Engine,
    EngineConfig, Outcome, POISONED, TtlIdemConfig,
};

/// The command [`Moody`] cannot decide.
const UNDECIDED: u64 = 13;
/// The query [`Moody`] cannot answer.
const UNANSWERED: u64 = 17;
/// The command whose second fact [`Moody`] cannot apply.
const HALF: u64 = 23;
/// The fact [`Grudge`] does not take once it is durable.
const UNWELCOME: u64 = 31;

/// An application that adds up what it is sent, and fails where its
/// commands and queries tell it to.
struct Moody;

impl App for Moody {
    type Command = u64;
    type Query = u64;
    type Fact = u64;
    type Reply = u64;
    type Answer = u64;
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        state: &u64,
        command: &u64,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u64>,
    ) -> Result<u64, ()> {
        assert!(*command != UNDECIDED, "thirteen cannot be decided");
        if *command == HALF {
            // Two facts, of which the second cannot be applied.
            facts.push(1);
        }
        facts.push(*command);
        Ok(state + command)
    }

    fn apply(&self, state: &mut u64, fact: &u64, _ctx: &mut ApplyCtx<'_>) {
        assert!(*fact != HALF, "twenty-three cannot be applied");
        *state += fact;
    }

    fn query(&self, state: &u64, query: &u64, _ctx: &QueryCtx<'_>) -> u64 {
        assert!(*query != UNANSWERED, "seventeen cannot be answered");
        state + query
    }

    fn encode_fact(&self, fact: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        bytes
            .try_into()
            .map(u64::from_le_bytes)
            .map(DecodeOutcome::Value)
            .map_err(|_| CodecError::new("not eight bytes"))
    }

    fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        self.decode_fact(bytes, ctx)
    }
}

/// Hooks that fail on one fact once its record is durable.
struct Grudge;

impl Hooks<Moody> for Grudge {
    const AFTER_COMMIT: bool = true;

    fn after_commit(&mut self, _lsn: Lsn, _key: &[u8], facts: &[u64]) {
        assert!(!facts.contains(&UNWELCOME), "thirty-one is not welcome");
    }
}

type Out = Outcome<Moody>;
type E<H = ()> = Engine<Moody, u64, H>;

fn open<H: Hooks<Moody>>(log: &MemLog, hooks: H) -> E<H> {
    let cfg = EngineConfig::default();
    Engine::open(Arc::new(Moody), hooks, Box::new(log.reopen()), None, cfg).unwrap()
}

fn drain<H: Hooks<Moody>>(e: &mut E<H>) -> Vec<(u64, Out)> {
    let mut out = Vec::new();
    while let Some(o) = e.next_outcome() {
        out.push(o);
    }
    out
}

/// Ticks until the engine has nothing left to do, and returns what came out.
fn settle<H: Hooks<Moody>>(e: &mut E<H>) -> Vec<(u64, Out)> {
    let mut out = drain(e);
    for _ in 0..1000 {
        e.tick();
        out.extend(drain(e));
        if e.is_idle() {
            return out;
        }
    }
    panic!("the engine never became idle");
}

/// Runs `f`, in which the application must panic, as a driver that guards
/// its calls into the engine does, and returns what the panic said.
fn panic_of(f: impl FnOnce()) -> String {
    let payload = catch_unwind(AssertUnwindSafe(f)).expect_err("the application was to panic");
    match payload.downcast_ref::<&str>() {
        Some(text) => (*text).to_string(),
        None => payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default(),
    }
}

/// The answers among `out` for `token`.
fn answers(out: &[(u64, Out)], token: u64) -> Vec<&Out> {
    out.iter()
        .filter(|(t, o)| *t == token && o.is_answer())
        .map(|(_, o)| o)
        .collect()
}

/// A version of tables that holds nothing.
struct EmptyVersion;

impl StateVersion for EmptyVersion {
    fn position(&self) -> Lsn {
        Lsn::ZERO
    }

    fn kept(&self, _older: Lsn) -> u64 {
        0
    }

    fn get_in_memory(&self, _table: TableId, _key: &[u8]) -> Result<Option<&[u8]>, NotLoaded> {
        Ok(None)
    }

    fn get(&self, _table: TableId, _key: &[u8], _out: &mut Vec<u8>) -> Result<bool, StoreError> {
        Ok(false)
    }

    fn range(
        &self,
        _table: TableId,
        _range: KeyRange<'_>,
        _limit: usize,
        _visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StoreError> {
        Ok(true)
    }
}

/// What each public function of the engine does once the engine is
/// poisoned. Every function is here, so that one added later has to be
/// thought about: `every_public_function_of_the_engine_is_accounted_for`
/// compares this list with the source.
///
/// - `made`: makes an engine, and is not a call on one.
/// - `reads`: says what is, and decides nothing. These are the exemptions:
///   they cannot refuse, since they return no outcome and no error.
/// - `stops`: the driver's own stop, which keeps the driver's reason.
/// - `refused`: takes a request, and refuses it `Stopped` with [`POISONED`].
/// - `error`: returns the error of a stopped engine.
/// - `nothing`: finds the engine stopped, and has nothing to do or to give.
const CALLS: &[(&str, &str)] = &[
    ("open", "made"),
    ("open_with_pending_dir", "made"),
    ("from_core", "made"),
    ("state", "reads"),
    ("core", "reads"),
    ("hooks", "reads"),
    ("partition", "reads"),
    ("assigned", "reads"),
    ("durable", "reads"),
    ("settled", "reads"),
    ("now", "reads"),
    ("is_stopped", "reads"),
    ("stop_reason", "reads"),
    ("is_poisoned", "reads"),
    ("taken", "reads"),
    ("can_accept", "reads"),
    ("is_appending", "reads"),
    ("wait_ends_on_bell", "reads"),
    ("is_gathering", "reads"),
    ("is_idle", "reads"),
    ("next_timer", "reads"),
    ("stats", "reads"),
    ("held", "reads"),
    ("append_stamp", "reads"),
    ("halt", "stops"),
    ("step_down", "stops"),
    ("command", "refused"),
    ("query", "refused"),
    ("signal", "refused"),
    ("subscribe", "refused"),
    ("subscribe_after", "refused"),
    ("unsubscribe", "refused"),
    ("change", "refused"),
    ("command_with", "refused"),
    ("system", "refused"),
    ("stamp", "refused"),
    ("query_with", "refused"),
    ("subscribe_with", "refused"),
    ("subscribe_after_with", "refused"),
    ("close", "error"),
    ("reader", "error"),
    ("reader_factory", "nothing"),
    ("set_time", "nothing"),
    ("note_idle", "nothing"),
    ("wait", "nothing"),
    ("watch_fd", "nothing"),
    ("set_wake", "nothing"),
    ("stop_gathering", "nothing"),
    ("drop_subscription", "nothing"),
    ("cut_subscription", "nothing"),
    ("take_catch_up", "nothing"),
    ("watch_system", "nothing"),
    ("next_system", "nothing"),
    ("caught_up", "nothing"),
    ("note_publish_topic_mismatches", "nothing"),
    ("end_subscriptions", "nothing"),
    ("tick", "nothing"),
    ("next_outcome", "nothing"),
    ("next_released", "nothing"),
    ("take_version", "nothing"),
    ("next_load", "nothing"),
    ("loaded", "nothing"),
    ("residency", "reads"),
    ("wants_state", "reads"),
    ("rebuild", "error"),
    ("window_breaches", "reads"),
    ("stuck_timers", "reads"),
    ("open_floor", "reads"),
    ("first_lsn", "reads"),
    ("current_run", "reads"),
    ("checks_in_flight", "reads"),
    ("catching_up", "reads"),
    ("set_run", "nothing"),
    ("retired", "nothing"),
    ("forget", "nothing"),
    ("table_get", "reads"),
    ("table_count", "reads"),
    ("table_keys", "reads"),
    ("spent", "nothing"),
    ("tables_version", "reads"),
    ("incarnation", "reads"),
    ("query_with_incarnation", "refused"),
    ("subscribe_after_with_incarnation", "refused"),
    ("subscribe_as", "refused"),
    ("subscribe_as_with", "refused"),
    ("wait_durable", "refused"),
    ("boundaries", "refused"),
    ("command_causal", "refused"),
    ("command_with_meta", "refused"),
    ("tick_with_timer_clock", "nothing"),
    ("observer", "reads"),
    ("set_observer", "nothing"),
    ("set_observer_sender", "nothing"),
    ("observer_decryptor", "reads"),
    ("set_observer_decryptor", "nothing"),
    ("observer_default_namespace", "reads"),
    ("set_observer_default_namespace", "nothing"),
    ("observer_node_id", "reads"),
    ("set_observer_node_id", "nothing"),
    ("set_drop_unkeyed_facts", "nothing"),
    ("envelope_at", "reads"),
    ("last_envelope", "reads"),
    ("read_only_fence", "reads"),
    ("sync_read_only_fence", "nothing"),
    ("fence_read_only", "refused"),
    ("unfence_read_only", "refused"),
    ("timer_prefetched_len", "reads"),
    ("set_disk_timer_wheel", "nothing"),
    ("set_disk_timer_wheel_factory", "nothing"),
    ("ttl_idem_ram_len", "reads"),
    ("ttl_idem_spilled_count", "reads"),
    ("ttl_idem_stats", "reads"),
    ("set_ttl_idempotency", "nothing"),
    ("set_ttl_idempotency_factory", "nothing"),
    ("flush_auxiliary_stores", "nothing"),
];

/// Makes every call a driver can make on `e`, in which the application has
/// panicked and which its driver has not halted, and checks what
/// [`CALLS`] says of each. Returns what came out of the engine first.
fn every_later_call_is_refused<H: Hooks<Moody>>(e: &mut E<H>) -> Vec<(u64, Out)> {
    let a = Caller::key(b"a");
    let env = CausalEnvelope::new(
        NamespaceId::DEFAULT,
        HlcTimestamp::ZERO,
        NodeId::new(1),
        1,
        [0; 32],
        None,
    );
    // The panic alone poisons the engine, before any later call.
    assert!(e.is_poisoned());
    // refused
    e.command(10, &a, None, 1);
    e.query(11, &a, None, 0);
    e.signal(12, b"a", Bytes::from_static(b"s"));
    e.subscribe(13, b"a");
    e.subscribe_after(14, b"a", zr_core::Position::default());
    e.unsubscribe(15, b"a");
    e.command_with(16, &a, None, 1, Promise::Replicated);
    e.query_with(17, &a, None, 0, Promise::Replicated);
    e.subscribe_with(18, b"a", Promise::Replicated);
    e.subscribe_after_with(19, b"a", zr_core::Position::default(), Promise::Replicated);
    e.query_with_incarnation(20, &a, None, None, 0, Promise::Replicated);
    e.subscribe_after_with_incarnation(
        21,
        b"a",
        zr_core::Position::default(),
        None,
        Promise::Replicated,
    );
    e.wait_durable(22, 0, Lsn::ZERO);
    e.boundaries(23, None);
    e.subscribe_as(24, b"caller", b"a", None);
    e.subscribe_as_with(25, b"caller", b"a", None, None, Promise::Replicated);
    e.command_causal(
        26,
        &a,
        None,
        CausalCommand::new(env, 1),
        Promise::Replicated,
    );
    e.command_with_meta(
        27,
        &a,
        None,
        1,
        Some(CommandMeta::new(env)),
        Promise::Replicated,
    );
    assert!(!e.tick());
    assert!(!e.tick_with_timer_clock(|| 0));
    let out = drain(e);
    for token in 10..=27 {
        let given = answers(&out, token);
        assert_eq!(given.len(), 1, "request {token}: {out:?}");
        let refusal = given[0]
            .refusal()
            .unwrap_or_else(|| panic!("request {token} was not refused: {out:?}"));
        assert_eq!(refusal.code, RefusalCode::Stopped, "request {token}");
        assert_eq!(refusal.detail, POISONED, "request {token}");
    }
    assert!(e.is_stopped());
    assert_eq!(e.stop_reason(), Some(POISONED));
    // refused, in what the call itself returns
    let refusal = e
        .change(b"m")
        .expect_err("a change of the members was taken");
    assert_eq!(refusal.code, RefusalCode::Stopped);
    assert_eq!(refusal.detail, POISONED);
    let refusal = e
        .system(1, &[(b"k", Timestamp(1))])
        .expect_err("a system record was taken");
    assert_eq!(refusal.code, RefusalCode::Stopped);
    assert_eq!(refusal.detail, POISONED);
    let refusal = e.stamp().expect_err("a stamp record was taken");
    assert_eq!(refusal.code, RefusalCode::Stopped);
    assert_eq!(refusal.detail, POISONED);
    let refusal = e
        .fence_read_only(1)
        .expect_err("a read-only fence record was taken");
    assert_eq!(refusal.code, RefusalCode::Stopped);
    assert_eq!(refusal.detail, POISONED);
    let refusal = e
        .unfence_read_only(1)
        .expect_err("an unfence record was taken");
    assert_eq!(refusal.code, RefusalCode::Stopped);
    assert_eq!(refusal.detail, POISONED);
    // error
    assert!(matches!(e.close(), Err(LogError::Stopped)));
    assert!(matches!(e.reader(), Err(LogError::Stopped)));
    assert!(e.reader_factory().is_none());
    let copy = Core::new(Arc::new(Moody), 0, 1024, 1 << 20);
    assert!(e.rebuild(copy).is_err());
    // nothing
    let now = e.now();
    e.set_time(now);
    let _ = (
        e.open_floor(),
        e.first_lsn(),
        e.current_run(),
        e.checks_in_flight(),
        e.catching_up(),
        e.incarnation(),
    );
    e.set_run(
        zr_core::Run {
            kind: zr_core::RunKind::Strict,
            floor: Lsn::ZERO,
            id: 1,
            hash: 0,
        },
        zero_rs_engine::RunHistory::default(),
    );
    assert!(e.current_run().is_none());
    e.note_idle();
    e.wait(Duration::ZERO);
    assert!(!e.watch_fd(None));
    assert!(!e.watch_fd(Some(0)));
    e.set_wake(None);
    e.set_wake(Some(Arc::new(|| {})));
    let _ = (e.observer(), e.last_envelope(), e.envelope_at(Lsn(1)));
    let fence_before = e.read_only_fence().clone();
    let mut synced_fence = fence_before.clone();
    synced_fence.fence_read_only(9).unwrap();
    e.sync_read_only_fence(&synced_fence);
    assert_eq!(
        e.read_only_fence().current_epoch(),
        fence_before.current_epoch()
    );
    assert_eq!(e.read_only_fence().is_fenced(), fence_before.is_fenced());
    e.set_observer(Some(Arc::new(BoundedObserverTap::new(4))));
    assert!(e.observer().is_none());
    e.set_observer(None);
    let (obs_tx, _obs_rx) = zero_rs_engine::observer_channel(4);
    e.set_observer_sender(Some(obs_tx));
    assert!(e.observer().is_none());
    e.set_observer_sender(None);
    e.set_observer_decryptor(Some(Arc::new(zero_rs_engine::NoopDecryptor)));
    assert!(e.observer_decryptor().is_none());
    e.set_observer_decryptor(None);
    let ns_before = e.observer_default_namespace();
    e.set_observer_default_namespace(zr_base::NamespaceId::new(77));
    assert_eq!(e.observer_default_namespace(), ns_before);
    let node_before = e.observer_node_id();
    e.set_observer_node_id(Some(999));
    assert_eq!(e.observer_node_id(), node_before);
    e.set_observer_node_id(None);
    e.set_drop_unkeyed_facts(true);
    let prefetched_before = e.timer_prefetched_len();
    e.set_disk_timer_wheel(
        zr_state::MemStore::new(&[]),
        zr_state::TimerWheelConfig::default(),
    );
    e.set_disk_timer_wheel_factory(Arc::new(|| {
        Ok((
            Box::new(zr_state::MemStore::new(&[])),
            zr_state::TimerWheelConfig::default(),
        ))
    }))
    .unwrap();
    assert_eq!(e.timer_prefetched_len(), prefetched_before);
    e.set_ttl_idempotency(zr_state::MemStore::new(&[]), TtlIdemConfig::default());
    e.set_ttl_idempotency_factory(Arc::new(|| {
        Ok((
            Box::new(zr_state::MemStore::new(&[])),
            TtlIdemConfig::default(),
        ))
    }))
    .unwrap();
    assert!(e.ttl_idem_ram_len().is_none());
    assert!(e.ttl_idem_spilled_count().is_none());
    assert!(e.ttl_idem_stats().is_none());
    e.flush_auxiliary_stores();
    e.stop_gathering();
    assert!(!e.drop_subscription(&13, b"a"));
    assert!(!e.cut_subscription(&13, b"a"));
    assert!(e.take_catch_up().is_none());
    e.watch_system();
    assert!(e.next_system().is_none());
    e.caught_up(1, Lsn(0), CaughtUp::Done);
    let mismatches = e.stats().publish_topic_mismatches;
    e.note_publish_topic_mismatches(3);
    assert_eq!(e.stats().publish_topic_mismatches, mismatches);
    e.end_subscriptions(Refusal::new(RefusalCode::ShuttingDown, "over"));
    assert!(!e.tick());
    assert!(drain(e).is_empty());
    assert!(e.next_released().is_none());
    assert!(e.is_idle());
    assert!(e.next_timer().is_none());
    // An engine with no tables takes no version and has no load to give,
    // so none can be handed back to `loaded`, and no tags.
    e.take_version(Arc::new(EmptyVersion));
    assert!(e.next_load().is_none());
    assert!(e.residency().is_none());
    // Nor does it wait for a copy of its state, or keep breaches or timers
    // tried again.
    assert!(e.wants_state().is_none());
    assert!(e.window_breaches().is_empty());
    assert!(e.stuck_timers().is_empty());
    // Nor any version to let go of or seed loaders with, hint to give back,
    // or table to empty or look in.
    assert!(e.retired().is_none());
    assert!(e.spent().is_none());
    assert!(e.tables_version().is_none());
    assert!(!e.forget());
    assert!(e.table_get(TableId(1), b"a").is_none());
    assert!(e.table_count(TableId(1), b"a", &mut [0; 1]).is_none());
    assert!(e.table_keys().is_empty());
    // No call that returned made the engine whole again.
    assert!(e.is_poisoned());
    assert_eq!(e.stop_reason(), Some(POISONED));
    out
}

#[test]
fn every_public_function_of_the_engine_is_accounted_for() {
    let source = include_str!("../src/engine.rs");
    // The functions of the engine itself: from its first one on.
    let mut found: Vec<&str> = source
        .lines()
        .skip_while(|line| !line.starts_with("    pub fn open("))
        .filter_map(|line| line.strip_prefix("    pub fn "))
        .filter_map(|rest| rest.split(['(', '<']).next())
        .collect();
    let mut listed: Vec<&str> = CALLS.iter().map(|(name, _)| *name).collect();
    found.sort_unstable();
    listed.sort_unstable();
    assert_eq!(
        found, listed,
        "say in CALLS what the function does once the engine is poisoned, and call it in \
         every_later_call_is_refused"
    );
}

#[test]
fn after_a_panic_in_apply_every_later_call_is_refused_by_name() {
    let log = MemLog::new();
    let mut e = open(&log, ());
    let a = Caller::key(b"a");
    e.command(1, &a, None, 5);
    let first = settle(&mut e);
    assert!(matches!(
        answers(&first, 1).as_slice(),
        [Outcome::Accepted { .. }]
    ));
    let (state, durable) = (*e.state(), e.durable());

    let said = panic_of(|| e.command(2, &a, None, HALF));
    assert_eq!(said, "twenty-three cannot be applied");
    // The state holds the first of the record's two facts and not the
    // second: nothing may be decided on it, and no answer given from it.
    assert_eq!(*e.state(), state + 1);

    let out = every_later_call_is_refused(&mut e);
    // The token of the request that panicked went with the panic.
    assert!(answers(&out, 2).is_empty(), "{out:?}");
    assert_eq!(*e.state(), state + 1);
    // Nothing of the record, and nothing decided after it, reached the log.
    let again = open(&log, ());
    assert_eq!((*again.state(), again.assigned()), (state, durable));
}

#[test]
fn after_a_panic_in_decide_every_later_call_is_refused_by_name() {
    let log = MemLog::new();
    let mut e = open(&log, ());
    let a = Caller::key(b"a");
    e.command(1, &a, None, 5);
    settle(&mut e);
    let (state, durable) = (*e.state(), e.durable());

    // A command whose record is not yet durable when the next one panics.
    e.command(3, &a, None, 2);
    let said = panic_of(|| e.command(2, &a, None, UNDECIDED));
    assert_eq!(said, "thirteen cannot be decided");

    let out = every_later_call_is_refused(&mut e);
    assert!(answers(&out, 2).is_empty(), "{out:?}");
    // What the engine held for a record that was not durable is refused
    // by name as well, once, and the record reaches no log.
    let held = answers(&out, 3);
    assert_eq!(held.len(), 1, "{out:?}");
    let refusal = held[0].refusal().expect("the record was not durable");
    assert_eq!(refusal.code, RefusalCode::Stopped, "{refusal:?}");
    assert_eq!(refusal.detail, POISONED);
    let again = open(&log, ());
    assert_eq!((*again.state(), again.assigned()), (state, durable));
}

#[test]
fn after_a_panic_in_a_hook_every_later_call_is_refused_by_name() {
    let log = MemLog::new();
    let mut e = open(&log, Grudge);
    let a = Caller::key(b"a");
    e.command(1, &a, None, UNWELCOME);
    // The hook runs on the tick that finds the record durable.
    let said = panic_of(|| {
        settle(&mut e);
    });
    assert_eq!(said, "thirty-one is not welcome");

    let out = every_later_call_is_refused(&mut e);
    // The record was durable before the hook ran, so its command keeps the
    // one answer it had: accepted.
    assert!(
        matches!(answers(&out, 1).as_slice(), [Outcome::Accepted { .. }]),
        "{out:?}"
    );
    let again = open(&log, ());
    assert_eq!(*again.state(), UNWELCOME);
}

#[test]
fn a_driver_that_halts_a_poisoned_engine_keeps_its_own_reason() {
    let log = MemLog::new();
    let mut e = open(&log, ());
    let a = Caller::key(b"a");
    e.command(1, &a, None, 5);
    settle(&mut e);

    let said = panic_of(|| e.command(2, &a, None, HALF));
    assert_eq!(said, "twenty-three cannot be applied");
    // A driver that caught the panic says what it saw, and that is what
    // callers are told, in place of the engine's own words.
    e.halt(format!("the application panicked: {said}"));
    assert!(e.is_poisoned());

    e.command(3, &a, None, 1);
    e.query(4, &a, None, 0);
    assert!(!e.tick());
    let out = drain(&mut e);
    for token in [3, 4] {
        let given = answers(&out, token);
        assert_eq!(given.len(), 1, "request {token}: {out:?}");
        let refusal = given[0]
            .refusal()
            .unwrap_or_else(|| panic!("request {token} was not refused: {out:?}"));
        assert_eq!(refusal.code, RefusalCode::Stopped, "request {token}");
        assert_eq!(
            refusal.detail, "the application panicked: twenty-three cannot be applied",
            "request {token}"
        );
    }
    assert!(e.is_poisoned());
    assert!(matches!(e.reader(), Err(LogError::Stopped)));
}

#[test]
fn a_query_that_panics_is_refused_alone_and_the_engine_goes_on() {
    let log = MemLog::new();
    let mut e = open(&log, ());
    let a = Caller::key(b"a");
    e.command(1, &a, None, 5);
    settle(&mut e);

    // The engine takes the panic itself: its driver sees none.
    e.query(2, &a, None, UNANSWERED);
    let out = settle(&mut e);
    let given = answers(&out, 2);
    assert_eq!(given.len(), 1, "{out:?}");
    let refusal = given[0].refusal().expect("the query is refused");
    assert_eq!(refusal.code, RefusalCode::Internal, "{refusal:?}");
    assert!(
        refusal.detail.contains("seventeen cannot be answered"),
        "{refusal:?}"
    );
    assert!(!e.is_stopped());
    assert!(!e.is_poisoned());

    // A query has the state to read only, so nothing was left half done,
    // and the engine decides and answers as before.
    e.command(3, &a, None, 2);
    e.query(4, &a, None, 1);
    let out = settle(&mut e);
    assert!(
        matches!(answers(&out, 3).as_slice(), [Outcome::Accepted { .. }]),
        "{out:?}"
    );
    assert!(
        matches!(
            answers(&out, 4).as_slice(),
            [Outcome::Answer { answer: 8, .. }]
        ),
        "{out:?}"
    );
}

#[test]
fn a_query_that_panics_on_records_not_yet_durable_is_refused_once_they_are() {
    let log = MemLog::new();
    let mut e = open(&log, ());
    let a = Caller::key(b"a");
    log.hold(true);
    e.command(1, &a, None, 5);
    e.tick();

    // The panic came from reading a state with a record that is not
    // durable, so what it said waits for that record, as an answer would.
    e.query(2, &a, None, UNANSWERED);
    let early = drain(&mut e);
    assert!(early.is_empty(), "{early:?}");
    log.hold(false);
    let out = settle(&mut e);
    assert_eq!(out.len(), 2, "{out:?}");
    assert_eq!(out[0].0, 1);
    assert!(matches!(out[0].1, Outcome::Accepted { .. }), "{out:?}");
    assert_eq!(out[1].0, 2);
    let refusal = out[1].1.refusal().expect("the query is refused");
    assert_eq!(refusal.code, RefusalCode::Internal, "{refusal:?}");
    assert!(!e.is_poisoned());
}

#[test]
fn a_query_that_panics_on_records_a_failed_append_loses_is_told_only_that_the_partition_stopped() {
    let log = MemLog::new();
    let mut e = open(&log, ());
    let a = Caller::key(b"a");
    log.fail_next_appends(1);
    log.hold(true);
    e.command(1, &a, None, 5);
    e.tick();
    e.query(2, &a, None, UNANSWERED);
    let mut out = drain(&mut e);
    log.hold(false);
    e.tick();
    assert!(e.is_stopped());
    out.extend(drain(&mut e));

    // What the panic said came from a state that is lost.
    assert_eq!(out.len(), 2, "{out:?}");
    assert_eq!((out[0].0, out[1].0), (1, 2), "{out:?}");
    let stopped = out[0].1.refusal().expect("the command is refused").clone();
    assert_eq!(stopped.code, RefusalCode::Stopped, "{out:?}");
    assert_eq!(out[1].1, Outcome::Refused(stopped), "{out:?}");
}
