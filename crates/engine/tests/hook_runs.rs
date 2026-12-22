//! The hook before `decide`, on an application with tables whose data is
//! not in memory: it runs before every run of `decide`, with that run's
//! context, so what it builds from the context is the record's own; and a
//! read in it that misses makes the run a miss, whatever it returns.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use zr_core::record::RecordView;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Hooks, KeyRange, Log, Lsn,
    NotLoaded, PartitionId, Position, QueryCtx, StateStore, StateVersion, StoreError, TableId,
    Timer, Timestamp,
};
use zr_state::MemStore;
use zr_testkit::MemLog;
use zr_testkit::shelf::{self, Command, Fact, Shelf};

use zero_rs_engine::{Caller, Engine, EngineConfig, LoadJob, Outcome};

/// A version that holds nothing in memory: every key the engine does not
/// hold itself is loaded.
struct Cold(Arc<dyn StateVersion>);

impl StateVersion for Cold {
    fn position(&self) -> Lsn {
        self.0.position()
    }

    fn kept(&self, older: Lsn) -> u64 {
        self.0.kept(older)
    }

    fn get_in_memory(&self, _table: TableId, _key: &[u8]) -> Result<Option<&[u8]>, NotLoaded> {
        Err(NotLoaded)
    }

    fn get(&self, table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, StoreError> {
        self.0.get(table, key, out)
    }

    fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StoreError> {
        self.0.range(table, range, limit, visit)
    }
}

/// An engine over an empty store that holds nothing in memory, driven by
/// hand: the loads it asks for run when the test says.
struct Rig<H: Hooks<Shelf>> {
    e: Engine<Shelf, u64, H>,
    log: MemLog,
    version: Arc<dyn StateVersion>,
    out: HashMap<u64, Outcome<Shelf>>,
    token: u64,
}

impl<H: Hooks<Shelf>> Rig<H> {
    fn new(hooks: H) -> Rig<H> {
        let app = Arc::new(Shelf::new());
        let log = MemLog::new();
        let mut e = Engine::open(
            Arc::clone(&app),
            hooks,
            Box::new(log.reopen()),
            None,
            EngineConfig::default(),
        )
        .expect("the engine opens");
        let version: Arc<dyn StateVersion> = Arc::new(Cold(MemStore::new(app.tables()).version()));
        e.take_version(Arc::clone(&version));
        // A turn takes the version before the first command comes.
        e.tick();
        Rig {
            e,
            log,
            version,
            out: HashMap::new(),
            token: 0,
        }
    }

    fn at(&mut self, nanos: u64) {
        self.e.set_time(Timestamp(nanos));
    }

    fn send(&mut self, key: &[u8], command: Command) -> u64 {
        self.token += 1;
        self.e.command(self.token, &Caller::key(key), None, command);
        self.token
    }

    fn drain(&mut self) {
        while let Some((token, outcome)) = self.e.next_outcome() {
            if outcome.is_answer() {
                let earlier = self.out.insert(token, outcome);
                assert!(earlier.is_none(), "request {token} was answered twice");
            }
        }
    }

    /// Ticks until the engine is idle, and returns the loads it asked for,
    /// not run.
    fn quiet(&mut self) -> Vec<LoadJob> {
        let mut held = Vec::new();
        for _ in 0..1_000 {
            self.e.tick();
            self.drain();
            while let Some(job) = self.e.next_load() {
                held.push(job);
            }
            if self.e.is_idle() {
                return held;
            }
        }
        panic!("the engine never became idle: {:?}", self.e.stats());
    }

    fn load(&mut self, held: Vec<LoadJob>) {
        for mut job in held {
            job.run(&*self.version);
            self.e.loaded(job);
        }
    }

    /// Ticks, every load run as it is asked, until nothing waits.
    fn settle(&mut self) {
        for _ in 0..1_000 {
            let held = self.quiet();
            self.load(held);
            if self.e.is_idle() && self.e.stats().parked == 0 {
                return;
            }
        }
        panic!("the engine never settled: {:?}", self.e.stats());
    }

    fn position(&self, token: u64) -> Lsn {
        match self.out.get(&token) {
            Some(Outcome::Accepted { position, .. }) => position.lsn,
            other => panic!("request {token} was not accepted: {other:?}"),
        }
    }
}

/// The identifier a run builds from its context: the position and the
/// time it is given.
fn stamp(lsn: Lsn, at: Timestamp) -> Vec<u8> {
    let mut id = lsn.0.to_le_bytes().to_vec();
    id.extend_from_slice(&at.0.to_le_bytes());
    id
}

/// A hook that stamps every command with the position and the time of its
/// run: a count puts its value under a tag that is the stamp, and a put
/// puts the stamp as its value. It notes every run's position and time.
struct Stamps(Arc<Mutex<Vec<(u64, u64)>>>);

impl Hooks<Shelf> for Stamps {
    fn before_decide(
        &mut self,
        command: &Command,
        ctx: &DecideCtx<'_>,
    ) -> Result<Option<Command>, String> {
        self.0.lock().unwrap().push((ctx.lsn.0, ctx.now.0));
        let id = stamp(ctx.lsn, ctx.now);
        Ok(match command {
            Command::Count { counter, .. } => Some(Command::Count {
                counter: counter.clone(),
                tag: id,
            }),
            Command::Put { item, .. } => Some(Command::Put {
                item: item.clone(),
                value: id,
            }),
            _ => None,
        })
    }
}

/// A command whose data is not in memory runs again once it is loaded, and
/// its hook with it: in between, another command takes the position the
/// first run was given. Each record then carries the stamp of its own
/// position and time, and no two carry one stamp. A hook run once, its
/// command kept for the run after the load, would stamp the second command's
/// position on the first command's record.
#[test]
fn hook_and_decide_see_the_records_position() {
    let runs = Arc::new(Mutex::new(Vec::new()));
    let mut rig = Rig::new(Stamps(Arc::clone(&runs)));

    rig.at(100);
    let count = Command::Count {
        counter: b"c".to_vec(),
        tag: Vec::new(),
    };
    let first = rig.send(b"c", count);
    let held = rig.quiet();
    assert!(!held.is_empty(), "the count missed and waits for its load");
    assert!(!rig.out.contains_key(&first), "{:?}", rig.out.get(&first));

    rig.at(200);
    let put = Command::Put {
        item: b"p".to_vec(),
        value: Vec::new(),
    };
    let second = rig.send(b"p", put);
    assert!(rig.quiet().is_empty(), "a blind put loads nothing");

    rig.at(300);
    rig.load(held);
    rig.settle();
    let (a, b) = (rig.position(first), rig.position(second));

    // The put took the position the count's first run was given, and the
    // count's hook ran again, with its own record's position.
    let runs = runs.lock().unwrap().clone();
    assert_eq!(runs.len(), 3, "{runs:?}");
    assert_eq!(runs[0], (b.0, 100), "{runs:?}");
    assert_eq!(runs[1], (b.0, 200), "{runs:?}");
    assert_eq!(runs[2], (a.0, 300), "{runs:?}");
    assert!(b < a);

    // Every record carries the stamp of its own position and time.
    let app = Shelf::new();
    let mut ids = BTreeSet::new();
    let mut reader = rig.log.reader().expect("a reader of the log");
    reader
        .read(Lsn(1), usize::MAX, &mut |lsn, payload| {
            let view = RecordView::parse(payload).expect("a record");
            let cctx = CodecCtx::new(0, view.key, Position { partition: 0, lsn });
            let fact_count = view.fact_count();
            for (idx, bytes) in view.facts().enumerate() {
                let fact_ctx = cctx.with_fact_position(idx as u32, fact_count);
                let id = match app.decode_fact(bytes, &fact_ctx).expect("a fact") {
                    DecodeOutcome::Value(Fact::Tag(tag, _)) => tag,
                    DecodeOutcome::Value(Fact::Item(_, value)) => value,
                    other => panic!("a fact the test did not make: {other:?}"),
                };
                assert_eq!(id, stamp(lsn, view.at), "the record at {lsn:?}");
                assert!(ids.insert(id), "two records carry one stamp");
            }
            Ok(())
        })
        .expect("the log reads");
    assert_eq!(ids.len(), 2);
}

/// A hook that reads an item before every put and rejects the put if the
/// item is not in memory.
struct Looks;

impl Hooks<Shelf> for Looks {
    fn before_decide(
        &mut self,
        command: &Command,
        ctx: &DecideCtx<'_>,
    ) -> Result<Option<Command>, String> {
        if let Command::Put { .. } = command {
            ctx.store
                .get(shelf::ITEMS, b"looked")
                .map_err(|NotLoaded| "the item was not in memory".to_string())?;
        }
        Ok(None)
    }
}

/// A read in the hook that misses makes the run a miss, though the hook
/// rejects: the command is set aside, not rejected, and decided once the
/// record is loaded. The put reads nothing in `decide`, so the miss is the
/// hook's alone.
#[test]
fn a_miss_in_the_hook_is_a_miss_of_the_run() {
    let mut rig = Rig::new(Looks);
    let put = Command::Put {
        item: b"p".to_vec(),
        value: b"1".to_vec(),
    };
    let t = rig.send(b"p", put);
    let held = rig.quiet();
    assert!(!held.is_empty(), "the hook's read is loaded");
    assert!(!rig.out.contains_key(&t), "{:?}", rig.out.get(&t));
    let s = rig.e.stats();
    assert_eq!((s.rejected, s.parked), (0, 1), "{s:?}");
    assert!(s.misses >= 1, "{s:?}");

    rig.load(held);
    rig.settle();
    assert_eq!(rig.position(t), Lsn(1));
    assert_eq!(rig.e.stats().rejected, 0);
}

/// Counts how many times `before_decide` ran.
struct CountBefore(Arc<AtomicUsize>);

impl<A: App> Hooks<A> for CountBefore {
    fn before_decide(
        &mut self,
        _command: &A::Command,
        _ctx: &DecideCtx<'_>,
    ) -> Result<Option<A::Command>, A::Rejection> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(None)
    }
}

/// Minimal tableless app whose due timer synthesizes an internal command.
struct TimerApp;

#[derive(Clone, Debug)]
enum TimerCmd {
    Arm { id: u64, after: u64 },
    FromTimer(u64),
    External,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TimerFact {
    Armed { id: u64, due: u64, key: Vec<u8> },
    Fired(u64),
    External,
}

impl App for TimerApp {
    type Command = TimerCmd;
    type Query = ();
    type Fact = TimerFact;
    type Reply = ();
    type Answer = u64;
    type Rejection = String;
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        _state: &u64,
        command: &TimerCmd,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<TimerFact>,
    ) -> Result<(), String> {
        match command {
            TimerCmd::Arm { id, after } => facts.push(TimerFact::Armed {
                id: *id,
                due: ctx.now.0.saturating_add(*after),
                key: ctx.key.to_vec(),
            }),
            TimerCmd::FromTimer(id) => facts.push(TimerFact::Fired(*id)),
            TimerCmd::External => facts.push(TimerFact::External),
        }
        Ok(())
    }

    fn apply(&self, state: &mut u64, fact: &TimerFact, ctx: &mut ApplyCtx<'_>) {
        match fact {
            TimerFact::Armed { id, due, key } => {
                ctx.timers
                    .set(Timer::new(*id, Timestamp(*due), key.clone(), Vec::new()));
            }
            TimerFact::Fired(_) | TimerFact::External => *state += 1,
        }
    }

    fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
    }

    fn on_timer(&self, _state: &u64, timer: &Timer) -> Option<TimerCmd> {
        Some(TimerCmd::FromTimer(timer.id))
    }

    fn encode_fact(&self, fact: &TimerFact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match fact {
            TimerFact::Armed { id, due, key } => {
                out.push(1);
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&due.to_le_bytes());
                out.extend_from_slice(key);
            }
            TimerFact::Fired(id) => {
                out.push(2);
                out.extend_from_slice(&id.to_le_bytes());
            }
            TimerFact::External => out.push(3),
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<TimerFact>, CodecError> {
        let Some((&tag, rest)) = bytes.split_first() else {
            return Err(CodecError::new("empty fact"));
        };
        match tag {
            1 if rest.len() >= 16 => {
                let id = u64::from_le_bytes(rest[..8].try_into().unwrap());
                let due = u64::from_le_bytes(rest[8..16].try_into().unwrap());
                Ok(DecodeOutcome::Value(TimerFact::Armed {
                    id,
                    due,
                    key: rest[16..].to_vec(),
                }))
            }
            2 if rest.len() == 8 => {
                let id = u64::from_le_bytes(rest[..8].try_into().unwrap());
                Ok(DecodeOutcome::Value(TimerFact::Fired(id)))
            }
            3 if rest.is_empty() => Ok(DecodeOutcome::Value(TimerFact::External)),
            _ => Err(CodecError::new("invalid fact")),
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
fn timer_command_skips_before_decide_without_tables() {
    let calls = Arc::new(AtomicUsize::new(0));
    let app = Arc::new(TimerApp);
    let log = MemLog::new();
    let mut e = Engine::open(
        Arc::clone(&app),
        CountBefore(Arc::clone(&calls)),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .expect("engine opens");

    e.set_time(Timestamp(10));
    e.command(
        1,
        &Caller::key(b"k"),
        None,
        TimerCmd::Arm { id: 9, after: 5 },
    );
    for _ in 0..100 {
        e.tick();
        while e.next_outcome().is_some() {}
        if e.is_idle() {
            break;
        }
    }
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    // Reset after arming so the assertions isolate the timer command vs the next caller command.
    calls.store(0, Ordering::Relaxed);
    e.set_time(Timestamp(100));
    for _ in 0..100 {
        e.tick();
        while e.next_outcome().is_some() {}
        if e.is_idle() && e.stats().timers_fired >= 1 {
            break;
        }
    }
    assert_eq!(e.stats().timers_fired, 1);
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    // Confirm the timer-synthesized command actually produced its fact in the log.
    let mut saw_timer_fact = false;
    let mut reader = log.reader().expect("log reader");
    reader
        .read(Lsn(1), usize::MAX, &mut |lsn, payload| {
            let view = RecordView::parse(payload).expect("record");
            let cctx = CodecCtx::new(0, view.key, Position { partition: 0, lsn });
            for (idx, bytes) in view.facts().enumerate() {
                if let DecodeOutcome::Value(TimerFact::Fired(9)) = app
                    .decode_fact(
                        bytes,
                        &cctx.with_fact_position(idx as u32, view.fact_count()),
                    )
                    .expect("fact")
                {
                    saw_timer_fact = true;
                }
            }
            Ok(())
        })
        .expect("read log");
    assert!(saw_timer_fact, "expected timer command fact in log");

    e.command(2, &Caller::key(b"k"), None, TimerCmd::External);
    for _ in 0..100 {
        e.tick();
        while e.next_outcome().is_some() {}
        if e.is_idle() {
            break;
        }
    }
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[test]
fn timer_command_skips_before_decide_with_tables() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut rig = Rig::new(CountBefore(Arc::clone(&calls)));
    rig.at(10);
    rig.send(
        b"k",
        Command::Remind {
            id: 7,
            after: 5,
            item: b"x".to_vec(),
        },
    );
    rig.settle();
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    // Reset after arming so the assertions isolate the timer command vs the next caller command.
    calls.store(0, Ordering::Relaxed);
    rig.at(100);
    rig.settle();
    assert_eq!(rig.e.stats().timers_fired, 1);
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    // Confirm the timer-synthesized `Bump` command wrote its incremented item fact.
    let app = Shelf::new();
    let mut saw_bumped_item = false;
    let mut reader = rig.log.reader().expect("log reader");
    reader
        .read(Lsn(1), usize::MAX, &mut |lsn, payload| {
            let view = RecordView::parse(payload).expect("record");
            let cctx = CodecCtx::new(0, view.key, Position { partition: 0, lsn });
            for (idx, bytes) in view.facts().enumerate() {
                if let DecodeOutcome::Value(Fact::Item(k, v)) = app
                    .decode_fact(
                        bytes,
                        &cctx.with_fact_position(idx as u32, view.fact_count()),
                    )
                    .expect("fact")
                    && k == b"x"
                    && v == 1u64.to_le_bytes()
                {
                    saw_bumped_item = true;
                }
            }
            Ok(())
        })
        .expect("read log");
    assert!(saw_bumped_item, "expected timer command fact in log");

    rig.send(
        b"k",
        Command::Put {
            item: b"y".to_vec(),
            value: b"1".to_vec(),
        },
    );
    rig.settle();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}
