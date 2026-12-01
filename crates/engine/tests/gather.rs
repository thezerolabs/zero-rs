//! An engine on a log whose appends wait for a full flush of a device that
//! other logs share holds its next append back for more commands (DX0619):
//! until the batch holds as many records as the last append carried, until
//! it is full, or until a sixteenth of the time an append takes has passed,
//! whichever comes first. On any other log nothing waits.

use std::sync::Arc;

use zr_core::{LogError, Lsn, RefusalCode, Timestamp};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Ledger, Query};

use zero_rs_engine::{Caller, Engine, EngineConfig, Outcome};

type E = Engine<Ledger, u64>;

/// A millisecond, in nanoseconds.
const MS: u64 = 1_000_000;

/// The time the engine is first given.
const START: u64 = 1_000 * MS;

/// How long every append takes.
const TOOK: u64 = 4 * MS;

/// The longest wait for more commands: a sixteenth of `TOOK`.
const WAIT: u64 = TOOK / 16;

/// An engine on a log of its own, and the time it was last given.
struct Rig {
    log: MemLog,
    e: E,
    now: u64,
}

impl Rig {
    /// An engine on a log that says whether its appends wait for a shared
    /// full flush as `shares` says, given `START`.
    fn open(shares: bool, cfg: EngineConfig) -> Rig {
        let log = MemLog::new();
        log.share_full_flushes(shares);
        let e = Engine::open(Arc::new(Ledger), (), Box::new(log.reopen()), None, cfg).unwrap();
        let mut rig = Rig { log, e, now: 0 };
        rig.pass(START);
        rig
    }

    /// Such an engine once two appends of `TOOK` each have been made, the
    /// second of three records, and it is idle.
    fn timed(shares: bool, cfg: EngineConfig) -> Rig {
        let mut rig = Rig::open(shares, cfg);
        rig.log.hold(true);
        rig.deposit(1);
        assert!(
            rig.e.is_appending(),
            "nothing waits before an append has been timed"
        );
        for token in 2..=4 {
            rig.deposit(token);
        }
        rig.pass(TOOK);
        rig.log.hold(false);
        rig.e.tick();
        // The three that came in meanwhile are more than the first append
        // carried, so they are written at once.
        assert!(rig.e.is_appending() && !rig.e.is_gathering());
        assert_eq!(rig.drain(), vec![1]);
        assert_eq!(rig.written(), vec![2, 3, 4]);
        assert_eq!(rig.log.appends(), 2);
        assert_eq!(rig.counts(), (0, 0));
        rig
    }

    /// Gives the engine the time `nanos` on.
    fn pass(&mut self, nanos: u64) {
        self.now += nanos;
        self.e.set_time(Timestamp(self.now));
    }

    /// Offers a deposit and ticks. Returns what the tick returned.
    fn deposit(&mut self, token: u64) -> bool {
        self.e
            .command(token, &Caller::key(b"a"), None, Command::Deposit(1));
        self.e.tick()
    }

    /// The tokens of the outcomes released so far.
    fn drain(&mut self) -> Vec<u64> {
        let mut tokens = Vec::new();
        while let Some((token, _)) = self.e.next_outcome() {
            tokens.push(token);
        }
        tokens
    }

    /// Lets the append in flight take `TOOK`, and returns the tokens of
    /// what it released. The engine is idle then.
    fn written(&mut self) -> Vec<u64> {
        assert!(self.e.is_appending(), "an append is on its way");
        self.pass(TOOK);
        self.e.tick();
        let tokens = self.drain();
        assert!(self.e.is_idle());
        tokens
    }

    /// Appends begun after a wait, and those whose wait ran out.
    fn counts(&self) -> (u64, u64) {
        let s = self.e.stats();
        (s.gathers, s.gather_timeouts)
    }
}

#[test]
fn nothing_waits_before_an_append_has_been_timed() {
    let mut rig = Rig::open(true, EngineConfig::default());
    rig.log.hold(true);
    rig.deposit(1);
    for token in 2..=4 {
        rig.deposit(token);
    }
    // The first append ends in no time at all: nothing is timed yet.
    rig.log.hold(false);
    rig.e.tick();
    assert_eq!(rig.drain(), vec![1]);
    rig.e.tick();
    assert_eq!(rig.drain(), vec![2, 3, 4]);
    assert!(rig.deposit(5), "one record is written at once");
    assert!(rig.e.is_appending() && !rig.e.is_gathering());
    assert_eq!(rig.written(), vec![5]);
    assert_eq!(rig.counts(), (0, 0));
}

#[test]
fn the_next_append_waits_until_it_carries_as_many_records_as_the_last() {
    let mut rig = Rig::timed(true, EngineConfig::default());
    let began = rig.now;
    assert!(!rig.deposit(5), "nothing to do but wait");
    assert!(rig.e.is_gathering() && !rig.e.is_appending() && !rig.e.is_idle());
    assert_eq!(rig.e.next_timer(), Some(Timestamp(began + WAIT)));
    rig.pass(WAIT / 2);
    rig.deposit(6);
    assert!(rig.e.is_gathering(), "two of the three");
    assert_eq!(
        rig.e.next_timer(),
        Some(Timestamp(began + WAIT)),
        "the wait does not start again"
    );
    assert!(rig.deposit(7));
    assert!(rig.e.is_appending() && !rig.e.is_gathering());
    assert_eq!(rig.e.next_timer(), None);
    assert_eq!(rig.written(), vec![5, 6, 7]);
    assert_eq!(rig.log.appends(), 3, "the three went in one append");
    assert_eq!(rig.counts(), (1, 0));
}

#[test]
fn a_wait_that_runs_out_writes_what_was_built() {
    let mut rig = Rig::timed(true, EngineConfig::default());
    rig.deposit(5);
    assert!(rig.e.is_gathering());
    rig.pass(WAIT - 1);
    assert!(!rig.e.tick());
    assert!(rig.e.is_gathering(), "a nanosecond short of the end");
    rig.pass(1);
    assert!(rig.e.tick());
    assert!(rig.e.is_appending() && !rig.e.is_gathering());
    assert_eq!(rig.written(), vec![5]);
    assert_eq!(rig.counts(), (1, 1));
}

#[test]
fn a_batch_that_is_full_is_written_at_once() {
    // Full by its size: a large record fills it.
    let cfg = EngineConfig {
        max_batch_bytes: 512,
        ..EngineConfig::default()
    };
    let mut rig = Rig::timed(true, cfg);
    rig.e
        .command(5, &Caller::key(b"a"), None, Command::Pad(600));
    assert!(!rig.e.can_accept(), "the batch is full");
    assert!(rig.e.tick());
    assert!(rig.e.is_appending() && !rig.e.is_gathering());
    assert_eq!(rig.written(), vec![5]);

    // Full because the engine can hold no more outcomes: no command could
    // come to fill it.
    let cfg = EngineConfig {
        max_waiting: 4,
        ..EngineConfig::default()
    };
    let mut rig = Rig::timed(true, cfg);
    rig.deposit(5);
    assert!(rig.e.is_gathering());
    for token in 6..=8 {
        rig.e
            .query(token, &Caller::key(b"a"), None, &Query::Balance);
    }
    assert!(!rig.e.can_accept(), "four outcomes wait");
    assert!(rig.e.tick());
    assert!(rig.e.is_appending() && !rig.e.is_gathering());
    assert_eq!(rig.written(), vec![5, 6, 7, 8]);
    assert_eq!(rig.counts(), (1, 0), "it had waited, but not to the end");
}

#[test]
fn commands_sent_one_at_a_time_never_wait() {
    let mut rig = Rig::timed(true, EngineConfig::default());
    // The first after an append of three waits for two more, in vain.
    rig.deposit(5);
    rig.pass(WAIT);
    assert!(rig.e.tick());
    assert_eq!(rig.written(), vec![5]);
    for token in 6..=40 {
        assert!(rig.deposit(token));
        assert!(rig.e.is_appending(), "one is as many as the last carried");
        assert_eq!(rig.written(), vec![token]);
    }
    assert_eq!(rig.counts(), (1, 1));
}

#[test]
fn nothing_waits_on_a_log_that_does_not_share_full_flushes() {
    let mut rig = Rig::timed(false, EngineConfig::default());
    for token in 5..=20 {
        assert!(rig.deposit(token));
        assert!(rig.e.is_appending() && !rig.e.is_gathering());
        assert_eq!(rig.e.next_timer(), None);
        assert_eq!(rig.written(), vec![token]);
    }
    assert_eq!(rig.counts(), (0, 0));
}

#[test]
fn a_clock_that_went_back_has_nothing_wait() {
    // The engine's time stands still while the clock is behind it, so a
    // wait on that time might never end.
    let mut rig = Rig::timed(true, EngineConfig::default());
    rig.e.set_time(Timestamp(rig.now - MS));
    assert!(rig.deposit(5));
    assert!(rig.e.is_appending() && !rig.e.is_gathering());
    rig.e.set_time(Timestamp(rig.now));
    assert_eq!(rig.written(), vec![5]);
    assert_eq!(rig.counts(), (0, 0));

    // A wait under way ends as soon as the clock goes back.
    let mut rig = Rig::timed(true, EngineConfig::default());
    rig.deposit(5);
    assert!(rig.e.is_gathering());
    rig.e.set_time(Timestamp(rig.now - MS));
    assert!(rig.e.tick());
    assert!(rig.e.is_appending() && !rig.e.is_gathering());
    rig.e.set_time(Timestamp(rig.now));
    assert_eq!(rig.written(), vec![5]);
    assert_eq!(rig.counts(), (1, 0));
}

#[test]
fn a_stop_while_waiting_refuses_what_was_built_and_writes_nothing() {
    let mut rig = Rig::timed(true, EngineConfig::default());
    rig.deposit(5);
    assert!(rig.e.is_gathering());
    rig.e.halt("the driver gave up");
    assert!(rig.e.is_stopped() && !rig.e.is_gathering());
    assert_eq!(rig.e.next_timer(), None);
    let (token, outcome) = rig.e.next_outcome().unwrap();
    assert_eq!(token, 5);
    assert!(
        matches!(&outcome, Outcome::Refused(r) if r.code == RefusalCode::Stopped),
        "{outcome:?}"
    );
    rig.pass(TOOK);
    assert!(!rig.e.tick());
    assert_eq!(rig.log.appends(), 2, "nothing more was written");
    assert_eq!(rig.e.durable(), Lsn(4));
}

#[test]
fn a_shutdown_while_waiting_writes_what_was_built_at_once() {
    let mut rig = Rig::timed(true, EngineConfig::default());
    rig.deposit(5);
    assert!(rig.e.is_gathering());
    assert!(
        matches!(rig.e.close(), Err(LogError::Busy)),
        "the log is not closed under what was built"
    );
    rig.e.stop_gathering();
    assert!(!rig.e.is_gathering());
    assert_eq!(rig.e.next_timer(), None);
    assert!(rig.e.tick());
    assert_eq!(rig.written(), vec![5]);
    // Nor does anything wait after, not even one after an append of three.
    rig.log.hold(true);
    rig.deposit(6);
    rig.deposit(7);
    rig.deposit(8);
    rig.log.hold(false);
    rig.pass(TOOK);
    rig.e.tick();
    assert_eq!(rig.drain(), vec![6]);
    assert_eq!(rig.written(), vec![7, 8]);
    assert!(rig.deposit(9));
    assert!(rig.e.is_appending());
    assert_eq!(rig.written(), vec![9]);
    assert_eq!(rig.counts(), (0, 0), "no append began after a wait");
    rig.e.close().unwrap();
}

#[test]
fn the_counters_count_the_appends_that_waited_and_the_waits_that_ran_out() {
    let mut rig = Rig::timed(true, EngineConfig::default());
    // Three, as many as the last append carried.
    for token in 5..=7 {
        rig.deposit(token);
    }
    assert_eq!(rig.written(), vec![5, 6, 7]);
    assert_eq!(rig.counts(), (1, 0));
    // One, until the wait runs out.
    rig.deposit(8);
    rig.pass(WAIT);
    rig.e.tick();
    assert_eq!(rig.written(), vec![8]);
    assert_eq!(rig.counts(), (2, 1));
    // After an append of one, one is enough.
    rig.log.hold(true);
    assert!(rig.deposit(9));
    rig.deposit(10);
    rig.deposit(11);
    rig.log.hold(false);
    rig.pass(TOOK);
    rig.e.tick();
    assert_eq!(rig.drain(), vec![9]);
    assert!(
        rig.e.is_appending(),
        "two came in while it was on its way, and went at once"
    );
    assert_eq!(rig.written(), vec![10, 11]);
    assert_eq!(rig.counts(), (2, 1));
    // After an append of two, one waits for another.
    rig.deposit(12);
    assert!(rig.e.is_gathering());
    rig.deposit(13);
    assert_eq!(rig.written(), vec![12, 13]);
    assert_eq!(rig.counts(), (3, 1));
}
