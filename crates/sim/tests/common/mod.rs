//! What the scenarios share: the seeds, a mixed workload on the ledger, and
//! the way a failure is reported.

#![allow(dead_code, unused_imports)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Display;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub use zero_rs_sim::{
    Checked, Failure, LOG_DIR, Plan, Recovery, Report, Rule, SNAP_DIR, SimConfig, SimError,
    Workload, World, drive, run,
};
pub use zr_base::Rng;
pub use zr_core::record::RecordView;
pub use zr_core::{IdemKey, Lsn, RefusalCode};
pub use zr_engine::Outcome;
pub use zr_io::{Clock, Faults};
pub use zr_testkit::Ledger;
pub use zr_testkit::ledger::{Answer, Balance, Command, Query, Rejection};

/// One outcome with the token of its request.
pub type Out = (u64, Outcome<Ledger>);

/// The accounts the workload uses.
pub const ACCOUNTS: [&[u8]; 6] = [b"alice", b"bob", b"carol", b"dave", b"erin", b"frank"];

fn number(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|text| text.parse().ok())
}

/// The seeds of a scenario: `count` of them, starting at `base`.
///
/// `ZR_SIM_SEED` runs that one seed only, to repeat a failure.
/// `ZR_SIM_SKIP` skips the first seeds of every scenario, so that a run too
/// long for one go can be split into ranges: with it at `f`, the seeds are
/// `base + f` to `base + f + count - 1`, the last `count` of the seeds a
/// count of `f + count` would run.
pub fn seeds(base: u64, count: u64) -> Vec<u64> {
    match number("ZR_SIM_SEED") {
        Some(seed) => vec![seed],
        None => {
            let from = base + skipped();
            (from..from + count).collect()
        }
    }
}

/// How many seeds `ZR_SIM_SKIP` says to skip; none if it is not set. A value
/// that is not a number is refused rather than read as none, so that a run
/// never takes seeds it did not ask for.
fn skipped() -> u64 {
    let Some(value) = std::env::var_os("ZR_SIM_SKIP") else {
        return 0;
    };
    match value.to_str().and_then(|text| text.parse().ok()) {
        Some(skip) => skip,
        None => panic!("ZR_SIM_SKIP is {value:?}, which is not a number of seeds to skip"),
    }
}

/// The seeds of the soak: `count` of them unless `ZR_SIM_SEEDS` says how
/// many.
pub fn soak_seeds(base: u64, count: u64) -> Vec<u64> {
    seeds(base, number("ZR_SIM_SEEDS").unwrap_or(count))
}

/// How many steps the soak takes per seed: `steps` unless `ZR_SIM_STEPS`
/// says how many.
pub fn soak_steps(steps: u64) -> u64 {
    number("ZR_SIM_STEPS").unwrap_or(steps)
}

/// Whether one seed was asked for by name. A scenario that counts what
/// happened over all its seeds skips that count then.
pub fn one_seed() -> bool {
    number("ZR_SIM_SEED").is_some()
}

/// Sets a flag if it is dropped by a panic.
struct OnPanic<'a>(&'a AtomicBool);

impl Drop for OnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.store(true, Ordering::Relaxed);
        }
    }
}

/// Runs `one` for every seed, spread over the cores, and gives back what
/// each run returned, in the order of the seeds.
///
/// Every run makes a world of its own, so the runs do not touch each other
/// and each is as repeatable as it would be alone. A run that fails says
/// which seed it was, and that fails the test.
pub fn each<T: Send>(seeds: Vec<u64>, one: impl Fn(u64) -> T + Sync) -> Vec<T> {
    let workers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(seeds.len())
        .max(1);
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let slots: Vec<Mutex<Option<T>>> = seeds.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let _flag = OnPanic(&failed);
                    while !failed.load(Ordering::Relaxed) {
                        let at = next.fetch_add(1, Ordering::Relaxed);
                        let Some(seed) = seeds.get(at) else { break };
                        let value = one(*seed);
                        *slots[at].lock().expect("no run holds a slot") = Some(value);
                    }
                })
            })
            .collect();
        // The first failure is the test's failure, with its own message.
        let mut failure = None;
        for worker in workers {
            if let Err(payload) = worker.join() {
                failure.get_or_insert(payload);
            }
        }
        if let Some(payload) = failure {
            std::panic::resume_unwind(payload);
        }
    });
    slots
        .into_iter()
        .map(|slot| {
            slot.into_inner()
                .expect("no run holds a slot")
                .expect("every seed was run")
        })
        .collect()
}

/// A run that failed: its seed, a line for the list of the seeds that
/// failed, and the whole failure with the end of its transcript.
pub type Failed = (u64, String, String);

/// A failure of the driver, for [`all_passed`].
pub fn failed(failure: Box<Failure>) -> Failed {
    let line = format!(
        "seed {} failed at step {}: {}",
        failure.seed, failure.step, failure.error
    );
    (failure.seed, line, failure.to_string())
}

/// What the runs counted, if every one passed. If not, every seed that
/// failed is listed with what it broke, and the test fails with the first
/// of them in full. A scenario that runs many seeds through the driver
/// collects its failures this way, so that one run shows them all.
#[track_caller]
pub fn all_passed<const N: usize>(runs: Vec<Result<[u64; N], Failed>>) -> Vec<[u64; N]> {
    let count = runs.len();
    let failures: Vec<&Failed> = runs.iter().filter_map(|run| run.as_ref().err()).collect();
    if let Some((seed, _, first)) = failures.first() {
        for (_, line, _) in &failures {
            println!("{line}");
        }
        panic!(
            "{} of {count} seeds failed, listed above. The first of them:\n{first}(ZR_SIM_SEED={seed} runs that seed alone)",
            failures.len()
        );
    }
    runs.into_iter().flatten().collect()
}

/// Adds up what the runs counted, column by column.
pub fn total<const N: usize>(runs: &[[u64; N]]) -> [u64; N] {
    let mut sum = [0; N];
    for run in runs {
        for (sum, count) in sum.iter_mut().zip(run) {
            *sum += count;
        }
    }
    sum
}

/// Fails the test, saying which seed it was and what led up to it.
#[track_caller]
pub fn fail(world: &World<Ledger>, what: impl Display) -> ! {
    let seed = world.config().seed;
    panic!(
        "seed {seed}: {what}\n--- the last lines of the transcript (ZR_SIM_SEED={seed} runs a scenario with this seed alone) ---\n{}",
        world.tail(60)
    )
}

/// The value of a result, or a failure that names the seed.
#[track_caller]
pub fn ok<T>(world: &World<Ledger>, result: Result<T, SimError>) -> T {
    match result {
        Ok(value) => value,
        Err(e) => fail(world, e),
    }
}

/// The report of a run, or a failure that names the seed and shows the end
/// of the transcript.
#[track_caller]
pub fn passed(result: Result<Report, Box<Failure>>) -> Report {
    match result {
        Ok(report) => report,
        Err(failure) => {
            panic!(
                "{failure}(ZR_SIM_SEED={} runs a scenario with this seed alone)",
                failure.seed
            )
        }
    }
}

/// A world on the ledger.
#[track_caller]
pub fn world(cfg: SimConfig) -> World<Ledger> {
    let seed = cfg.seed;
    World::new(Ledger, cfg)
        .unwrap_or_else(|e| panic!("seed {seed}: the world could not start: {e}"))
}

/// The snapshots whose files read back intact, oldest first.
#[track_caller]
pub fn intact(world: &World<Ledger>) -> Vec<(Lsn, Vec<u8>)> {
    match world.snapshots().intact() {
        Ok(intact) => intact,
        Err(e) => fail(world, format!("the snapshot files could not be read: {e}")),
    }
}

/// Crashes and recovers, then checks.
#[track_caller]
pub fn crash(world: &mut World<Ledger>) -> (Recovery, Checked) {
    let recovery = world.crash();
    let recovery = ok(world, recovery);
    let checked = world.check();
    (recovery, ok(world, checked))
}

/// Restarts without a crash, then checks.
#[track_caller]
pub fn restart(world: &mut World<Ledger>) -> (Recovery, Checked) {
    let recovery = world.restart();
    let recovery = ok(world, recovery);
    let checked = world.check();
    (recovery, ok(world, checked))
}

/// Checks, and fails with the seed if a rule was broken.
#[track_caller]
pub fn check(world: &mut World<Ledger>) -> Checked {
    let checked = world.check();
    ok(world, checked)
}

/// The one answer to `token` among `outcomes`.
#[track_caller]
pub fn answer<'a>(world: &World<Ledger>, outcomes: &'a [Out], token: u64) -> &'a Outcome<Ledger> {
    let mut answers = outcomes
        .iter()
        .filter(|(t, o)| *t == token && o.is_answer());
    match (answers.next(), answers.next()) {
        (Some((_, outcome)), None) => outcome,
        (None, _) => fail(world, format!("request {token} was not answered")),
        (Some(_), Some(_)) => fail(
            world,
            format!("request {token} was answered more than once"),
        ),
    }
}

/// The position and reply of a command that was accepted, and whether it
/// came back as a duplicate.
#[track_caller]
pub fn accepted(world: &World<Ledger>, outcomes: &[Out], token: u64) -> (Lsn, Balance, bool) {
    match answer(world, outcomes, token) {
        Outcome::Accepted {
            position,
            reply,
            duplicate,
        } => (position.lsn, *reply, *duplicate),
        other => fail(
            world,
            format!("request {token} was answered {other:?}, not accepted"),
        ),
    }
}

/// The records of the log that a timer caused, counted by timer id.
#[track_caller]
pub fn firings(world: &mut World<Ledger>) -> BTreeMap<u64, u64> {
    let records = world.records();
    let records = ok(world, records);
    let mut fired = BTreeMap::new();
    for (lsn, record) in &records {
        match RecordView::parse(record) {
            Ok(view) => {
                if let Some(id) = view.timer {
                    *fired.entry(id).or_insert(0) += 1;
                }
            }
            Err(e) => fail(
                world,
                format!("the record at position {lsn} cannot be parsed: {e}"),
            ),
        }
    }
    fired
}

/// What the workload issues besides deposits, withdrawals and queries.
#[derive(Clone, Copy, Debug)]
pub struct Mix {
    /// Reminders, which become timers.
    pub timers: bool,
    /// How many accounts may have subscribers. Zero for no subscriptions
    /// and no signals.
    pub subscribed: usize,
    /// Padding of up to this many bytes. Zero for none.
    pub pad: usize,
}

impl Mix {
    /// Everything.
    pub fn all() -> Mix {
        Mix {
            timers: true,
            subscribed: ACCOUNTS.len(),
            pad: 600,
        }
    }

    /// Only commands and queries.
    pub fn plain() -> Mix {
        Mix {
            timers: false,
            subscribed: 0,
            pad: 0,
        }
    }
}

/// One outcome as a workload saw it.
pub struct Seen {
    /// The token it came out for.
    pub token: u64,
    /// The outcome.
    pub outcome: Outcome<Ledger>,
    /// For an answer: the last position the engine had given out when the
    /// request was made. The answer may rest on everything up to there.
    pub asked_at: Option<u64>,
    /// For an answer: whether the engine had stopped already when the
    /// request was made.
    pub asked_stopped: bool,
}

/// A mixed workload on the ledger that also counts answers.
pub struct Load {
    mix: Mix,
    /// Commands sent with an idempotency key, to send again.
    sent: Vec<(IdemKey, usize, Command)>,
    next_idem: u128,
    next_timer: u64,
    /// Subscriptions asked for and not ended by the workload.
    subs: Vec<(u64, usize)>,
    /// Commands that write a record if they are accepted: the account, by
    /// token.
    recording: BTreeMap<u64, usize>,
    /// Where the engine stood when each request was made: the last position
    /// it had given out, and whether it had stopped. By token, oldest first.
    made: BTreeMap<u64, VecDeque<(u64, bool)>>,
    /// The same for the answer seen last.
    last_made: Option<(u64, bool)>,
    /// Requests made, by token.
    pub asked: BTreeMap<u64, u32>,
    /// Answers seen, by token.
    pub answered: BTreeMap<u64, u32>,
    /// Requests that were cut off by a recovery before they were answered.
    pub cut_off: u64,
    /// Commands acknowledged with a record of their own, the first time or
    /// as a duplicate: where the record is, and which account it is for.
    pub acked: BTreeSet<(u64, usize)>,
    /// Commands that came back as duplicates.
    pub duplicates: u64,
    /// Commands the ledger rejected.
    pub rejected: u64,
    /// Requests refused because the engine had stopped.
    pub refused_stopped: u64,
    /// Requests refused because the engine had no room.
    pub refused_overloaded: u64,
    /// Requests refused for any other reason.
    pub refused_otherwise: u64,
    /// Items pushed to subscribers.
    pub pushes: u64,
    /// Subscribers told that they lagged.
    pub lagged: u64,
    /// Subscribers told that the engine stopped.
    pub ended: u64,
    /// Recoveries after which the log no longer started at position 1.
    pub short_logs: u64,
}

impl Load {
    pub fn new(mix: Mix) -> Load {
        Load {
            mix,
            sent: Vec::new(),
            next_idem: 1,
            next_timer: 1,
            subs: Vec::new(),
            recording: BTreeMap::new(),
            made: BTreeMap::new(),
            last_made: None,
            asked: BTreeMap::new(),
            answered: BTreeMap::new(),
            cut_off: 0,
            acked: BTreeSet::new(),
            duplicates: 0,
            rejected: 0,
            refused_stopped: 0,
            refused_overloaded: 0,
            refused_otherwise: 0,
            pushes: 0,
            lagged: 0,
            ended: 0,
            short_logs: 0,
        }
    }

    fn idem(&mut self) -> IdemKey {
        self.next_idem += 1;
        IdemKey(self.next_idem << 20 | 0xD00D)
    }

    /// Sends a command that writes a record if it is accepted.
    fn record(
        &mut self,
        world: &mut World<Ledger>,
        account: usize,
        idem: Option<IdemKey>,
        command: Command,
    ) -> u64 {
        if let Some(idem) = idem {
            self.sent.push((idem, account, command.clone()));
        }
        let token = world.command(ACCOUNTS[account], idem, command);
        self.recording.insert(token, account);
        token
    }

    /// Issues one request, chosen by `rng`.
    pub fn one(&mut self, world: &mut World<Ledger>, rng: &mut Rng) {
        let account = rng.below(ACCOUNTS.len() as u64) as usize;
        let key = ACCOUNTS[account];
        let made = (world.engine().assigned().0, world.engine().is_stopped());
        let token = match rng.below(100) {
            0..=27 => {
                let idem = self.idem();
                self.record(
                    world,
                    account,
                    Some(idem),
                    Command::Deposit(rng.range(1, 100)),
                )
            }
            28..=35 => self.record(world, account, None, Command::Deposit(rng.range(1, 100))),
            36..=47 => {
                let idem = self.idem();
                self.record(
                    world,
                    account,
                    Some(idem),
                    Command::Withdraw(rng.range(1, 80)),
                )
            }
            48..=51 => world.command(key, None, Command::Touch),
            52..=53 => {
                let idem = self.idem();
                self.record(world, account, Some(idem), Command::Touch)
            }
            54..=65 => {
                let query = [Query::Balance, Query::Total, Query::Reminded][rng.below(3) as usize];
                world.query(key, None, &query)
            }
            66..=77 if !self.sent.is_empty() => self.resend(world, rng),
            78..=85 if self.mix.timers => {
                let id = if self.next_timer > 1 && rng.chance(1, 4) {
                    rng.range(1, self.next_timer - 1)
                } else {
                    self.next_timer += 1;
                    self.next_timer - 1
                };
                let note =
                    [b"note".as_slice(), b"drop", b"reject", b"again"][rng.below(4) as usize];
                let command = Command::Remind {
                    id,
                    after: rng.range(0, 600_000),
                    note: note.to_vec(),
                };
                let idem = if rng.chance(1, 2) {
                    Some(self.idem())
                } else {
                    None
                };
                self.record(world, account, idem, command)
            }
            86..=87 if self.mix.timers && self.next_timer > 1 => {
                let id = rng.range(1, self.next_timer - 1);
                self.record(world, account, None, Command::Forget { id })
            }
            88..=92 if self.mix.subscribed > 0 => {
                if self.subs.len() < 5 && rng.chance(2, 3) {
                    let account = rng.below(self.mix.subscribed as u64) as usize;
                    let token = world.subscribe(ACCOUNTS[account]);
                    self.subs.push((token, account));
                    token
                } else if !self.subs.is_empty() {
                    let (token, account) = self
                        .subs
                        .swap_remove(rng.below(self.subs.len() as u64) as usize);
                    if rng.chance(1, 4) {
                        // The subscriber goes away without a word, which
                        // is no request and gets no answer.
                        world.drop_subscription(token, ACCOUNTS[account]);
                        return;
                    }
                    world.unsubscribe(token, ACCOUNTS[account]);
                    token
                } else {
                    world.query(key, None, &Query::Total)
                }
            }
            93..=95 if self.mix.subscribed > 0 => world.signal(key, b"ping"),
            96..=97 if self.mix.pad > 0 => {
                let len = rng.below(self.mix.pad as u64 + 1) as usize;
                self.record(world, account, None, Command::Pad(len))
            }
            _ => self.record(world, account, None, Command::Deposit(1)),
        };
        *self.asked.entry(token).or_default() += 1;
        self.made.entry(token).or_default().push_back(made);
    }

    /// Sends something sent before once more, under the same idempotency
    /// key and for the same account.
    fn resend(&mut self, world: &mut World<Ledger>, rng: &mut Rng) -> u64 {
        let (idem, account, command) =
            self.sent[rng.below(self.sent.len() as u64) as usize].clone();
        let token = world.command(ACCOUNTS[account], Some(idem), command);
        self.recording.insert(token, account);
        token
    }

    /// Sends one of the commands sent before with an idempotency key once
    /// more, and counts it like the workload's own requests. Returns its
    /// token, or nothing if there was no such command.
    pub fn again(&mut self, world: &mut World<Ledger>, rng: &mut Rng) -> Option<u64> {
        if self.sent.is_empty() {
            return None;
        }
        let made = (world.engine().assigned().0, world.engine().is_stopped());
        let token = self.resend(world, rng);
        *self.asked.entry(token).or_default() += 1;
        self.made.entry(token).or_default().push_back(made);
        Some(token)
    }

    /// Makes a request of the test's own choosing and counts it like the
    /// workload's own. `request` makes it through the world and returns its
    /// token.
    pub fn ask(
        &mut self,
        world: &mut World<Ledger>,
        request: impl FnOnce(&mut World<Ledger>) -> u64,
    ) -> u64 {
        let made = (world.engine().assigned().0, world.engine().is_stopped());
        let token = request(world);
        *self.asked.entry(token).or_default() += 1;
        self.made.entry(token).or_default().push_back(made);
        token
    }

    /// Takes note of outcomes from a world driven by hand, and gives them
    /// back.
    pub fn seen(&mut self, outcomes: Vec<Out>) -> Vec<Out> {
        for (token, outcome) in &outcomes {
            Workload::<Ledger>::outcome(self, *token, outcome);
        }
        outcomes
    }

    /// Like [`Load::seen`], and says of each answer where the engine stood
    /// when its request was made.
    pub fn placed(&mut self, outcomes: Vec<Out>) -> Vec<Seen> {
        outcomes
            .into_iter()
            .map(|(token, outcome)| {
                Workload::<Ledger>::outcome(self, token, &outcome);
                let made = self.last_made.take();
                Seen {
                    token,
                    outcome,
                    asked_at: made.map(|(at, _)| at),
                    asked_stopped: made.is_some_and(|(_, stopped)| stopped),
                }
            })
            .collect()
    }

    /// After a recovery: what was not answered by then never will be.
    pub fn forget_unanswered(&mut self) {
        self.subs.clear();
        self.made.clear();
        for (token, asked) in &mut self.asked {
            let answered = self.answered.get(token).copied().unwrap_or(0);
            if answered < *asked {
                self.cut_off += u64::from(*asked - answered);
                *asked = answered;
            }
        }
    }

    /// How many requests have been answered.
    pub fn answers(&self) -> u64 {
        self.answered.values().map(|n| u64::from(*n)).sum()
    }

    /// Every request got exactly one answer, except those a recovery cut
    /// off, which got none. Holds whenever the engine holds nothing.
    pub fn one_answer_each(&self) -> Result<(), String> {
        for (token, asked) in &self.asked {
            let answered = self.answered.get(token).copied().unwrap_or(0);
            if answered != *asked {
                return Err(format!(
                    "token {token} made {asked} request(s) and got {answered} answer(s)"
                ));
            }
        }
        match self
            .answered
            .keys()
            .find(|token| !self.asked.contains_key(token))
        {
            Some(token) => Err(format!(
                "token {token} was answered and never asked anything"
            )),
            None => Ok(()),
        }
    }

    /// Every command this workload saw acknowledged is in the log, at the
    /// position it was acknowledged at, under the account it was for.
    /// Returns how many positions were looked up. This reads the log itself
    /// and does not go through the world's own check.
    #[track_caller]
    pub fn acknowledged_are_in_the_log(&self, world: &mut World<Ledger>) -> u64 {
        let records = world.records();
        let records = ok(world, records);
        let first = records.first().map_or(u64::MAX, |(lsn, _)| lsn.0);
        let by_position: BTreeMap<u64, &[u8]> = records
            .iter()
            .map(|(lsn, record)| (lsn.0, record.as_slice()))
            .collect();
        let mut found = 0;
        for (lsn, account) in &self.acked {
            if *lsn < first {
                // Released: a snapshot stands for it now.
                continue;
            }
            let Some(record) = by_position.get(lsn) else {
                fail(
                    world,
                    format!("the command acknowledged at position {lsn} is not in the log"),
                );
            };
            match RecordView::parse(record) {
                Ok(view) if view.key == ACCOUNTS[*account] => found += 1,
                Ok(view) => fail(
                    world,
                    format!(
                        "the command acknowledged at position {lsn} was for {}, and the record there is for {}",
                        String::from_utf8_lossy(ACCOUNTS[*account]),
                        String::from_utf8_lossy(view.key)
                    ),
                ),
                Err(e) => fail(
                    world,
                    format!("the record at position {lsn} cannot be parsed: {e}"),
                ),
            }
        }
        found
    }
}

impl Workload<Ledger> for Load {
    fn step(&mut self, world: &mut World<Ledger>, rng: &mut Rng, _step: u64) {
        for _ in 0..rng.below(4) {
            self.one(world, rng);
        }
    }

    fn outcome(&mut self, token: u64, outcome: &Outcome<Ledger>) {
        self.last_made = None;
        if outcome.is_answer() {
            *self.answered.entry(token).or_default() += 1;
            self.last_made = self.made.get_mut(&token).and_then(VecDeque::pop_front);
        }
        match outcome {
            Outcome::Accepted {
                position,
                duplicate,
                ..
            } => {
                if let Some(account) = self.recording.get(&token) {
                    self.acked.insert((position.lsn.0, *account));
                }
                self.duplicates += u64::from(*duplicate);
            }
            Outcome::Rejected(_) => self.rejected += 1,
            Outcome::Refused(refusal) => match refusal.code {
                RefusalCode::Stopped => self.refused_stopped += 1,
                RefusalCode::Overloaded => self.refused_overloaded += 1,
                _ => self.refused_otherwise += 1,
            },
            Outcome::Push { .. } => self.pushes += 1,
            Outcome::Lagged { .. } => self.lagged += 1,
            Outcome::Ended { .. } => self.ended += 1,
            _ => {}
        }
    }

    fn recovered(&mut self, world: &mut World<Ledger>) {
        self.forget_unanswered();
        if world
            .last_recovery()
            .is_some_and(|recovery| recovery.first > Lsn(1))
        {
            self.short_logs += 1;
        }
    }
}
