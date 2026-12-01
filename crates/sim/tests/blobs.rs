//! Uploads staged, pinned and swept beside a partition, on a simulated disk
//! that crashes between any two of the steps an upload goes through (its
//! staging, the commit of the fact that names it, its pin and the sweep)
//! and in the middle of each of them.
//!
//! Each upload is staged with an expiry, counted as the runtime counts it.
//! The client then names it in a delivery before its expiry, after it, to
//! a mailbox that turns it away, or never. Now and then the client cannot
//! reach the partition for a while and holds its deliveries; it sends them
//! once it can, and again after a crash those that were not answered. A
//! fact is in time if it is stamped no later than the expiry, whatever the
//! client meant. The partition publishes its floor at every step, a pin
//! follower takes a bounded step now and then and falls behind for a while
//! now and then, and a sweep removes a few expired blobs at its interval.
//! The process stops and the machine crashes now and then, and once in
//! most seeds the disk crashes at a chosen operation of the blob store.
//! After every recovery and now and then in between, every blob a fact in
//! time names is held. At the end, after one more crash, once the horizon
//! has passed every expiry and the sweep has run, nothing is staged and
//! every blob no committed fact names is gone.
//!
//! `ZR_SIM_SEEDS` sets how many seeds run and `ZR_SIM_SEED` runs one alone.

mod common;

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use common::{Clock, Faults, Outcome, Rng, SimConfig, World, each, one_seed, soak_seeds};
use zr_blob::{BlobConfig, FileBlobStore};
use zr_core::{BlobRef, BlobStore, StoreError, Timestamp};
use zr_engine::{BlobPinFollower, BlobPins, Follower, SharedBlobStore};
use zr_testkit::inbox::{Command, Inbox};
use zr_testkit::stores::IoSteps;

/// How many seeds run unless `ZR_SIM_SEEDS` says otherwise.
const SEEDS: u64 = 1_000;
/// How many steps each seed takes.
const STEPS: u64 = 300;
/// The directory of the blob store on the simulated disk.
const BLOB_DIR: &str = "blobs";
/// How long an upload is staged for, in nanoseconds: about forty steps.
const TTL: u64 = 3_000_000;
/// How often the sweep runs, in nanoseconds.
const SWEEP_EVERY: u64 = 500_000;
/// The operations of the blob store among which the planned crash falls.
const OPERATIONS: u64 = 2_000;

/// What the client does with an upload once it has its name, and what a
/// delivery sent turned out to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plan {
    /// Delivers it to an open mailbox before its expiry. A delivery sent
    /// is this if it is stamped no later than the expiry.
    InTime,
    /// Delivers it to an open mailbox after its expiry, against the rule.
    /// A delivery sent is this if it is stamped after the expiry.
    Late,
    /// Delivers it to a closed mailbox, which turns it away.
    TurnedAway,
    /// Never names it.
    Never,
}

/// An upload the client has the name of and has not named yet.
#[derive(Clone, Copy)]
struct Upload {
    blob: BlobRef,
    expires: Timestamp,
    plan: Plan,
    /// The client sends the delivery once the clock has reached this.
    at: Timestamp,
}

/// What a run counted.
#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    uploads: u64,
    in_time: u64,
    late: u64,
    turned_away: u64,
    refused: u64,
    pinned: u64,
    missing: u64,
    swept: u64,
    crashes: u64,
    restarts: u64,
    /// Crashes in the middle of an operation of the blob store.
    torn: u64,
    looks: u64,
}

impl Counts {
    fn add(self, other: Counts) -> Counts {
        Counts {
            uploads: self.uploads + other.uploads,
            in_time: self.in_time + other.in_time,
            late: self.late + other.late,
            turned_away: self.turned_away + other.turned_away,
            refused: self.refused + other.refused,
            pinned: self.pinned + other.pinned,
            missing: self.missing + other.missing,
            swept: self.swept + other.swept,
            crashes: self.crashes + other.crashes,
            restarts: self.restarts + other.restarts,
            torn: self.torn + other.torn,
            looks: self.looks + other.looks,
        }
    }
}

impl fmt::Display for Counts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} uploads; {} delivered in time, {} late, {} turned away, {} refused; \
             {} pinned, {} named and missing, {} swept; {} crashes, {} restarts and \
             {} crashes in the middle of a blob store operation; {} looks at the kept blobs",
            self.uploads,
            self.in_time,
            self.late,
            self.turned_away,
            self.refused,
            self.pinned,
            self.missing,
            self.swept,
            self.crashes,
            self.restarts,
            self.torn,
            self.looks
        )
    }
}

/// The blob store, the floors and the pin follower of one run of the
/// process.
struct Blobs {
    file: FileBlobStore,
    pins: Arc<BlobPins>,
    follower: BlobPinFollower<Inbox>,
}

/// One seed's world, and the client and blob side around it.
struct Sim {
    world: World<Inbox>,
    rng: Rng,
    /// Counts the operations of the blob store, and crashes the disk at
    /// the planned one.
    steps: IoSteps,
    blobs: Option<Blobs>,
    /// The pin follower takes a step in one step of the world in this many.
    pace: u64,
    /// For how many more steps the follower takes none.
    stalled: u64,
    /// For how many more steps the client cannot reach the partition.
    cut_off: u64,
    /// The uploads the client has not named yet.
    pending: Vec<Upload>,
    /// The deliveries sent and not answered, by token, with what each
    /// turned out to be.
    sent: BTreeMap<u64, (Upload, Plan)>,
    /// The content of every upload, to upload some of it again.
    contents: Vec<Vec<u8>>,
    /// The name of every upload the client was given, each once, in the
    /// order they were first given.
    uploaded: Vec<BlobRef>,
    /// The latest expiry of any upload.
    latest: Timestamp,
    /// When the next sweep is due, on the monotonic clock.
    due: u64,
    counts: Counts,
}

/// Writes `content` and stages it until `expires`.
fn stage(
    file: &mut FileBlobStore,
    content: &[u8],
    expires: Timestamp,
) -> Result<BlobRef, StoreError> {
    let id = file.begin_for(b"")?;
    if let Err(e) = file.write(id, content) {
        file.abort(id);
        return Err(e);
    }
    file.finish_staged(id, expires)
}

impl Sim {
    fn new(seed: u64) -> Result<Sim, String> {
        let faults = match seed % 3 {
            // At a crash, every write not synced is lost whole.
            0 => Faults {
                crash_keep: (0, 1),
                crash_tear: (0, 1),
                ..Faults::default()
            },
            // Or torn.
            1 => Faults {
                crash_keep: (0, 1),
                crash_tear: (1, 1),
                ..Faults::default()
            },
            // Or kept, torn or lost, as chance has it.
            _ => Faults::default(),
        };
        let world = World::new(
            Inbox,
            SimConfig {
                seed,
                faults,
                ..SimConfig::default()
            },
        )
        .map_err(|e| e.to_string())?;
        let mut rng = Rng::new(seed ^ 0x5741_6765_645f_626c);
        // Three seeds in four crash the disk once at an operation of the
        // blob store.
        let steps = if rng.chance(3, 4) {
            let disk = world.disk().clone();
            IoSteps::crash_at(rng.range(1, OPERATIONS), move || disk.crash())
        } else {
            IoSteps::new()
        };
        let due = world.clock().now() + SWEEP_EVERY;
        let pace = rng.range(1, 4);
        let mut sim = Sim {
            world,
            rng,
            steps,
            blobs: None,
            pace,
            stalled: 0,
            cut_off: 0,
            pending: Vec::new(),
            sent: BTreeMap::new(),
            contents: Vec::new(),
            uploaded: Vec::new(),
            latest: Timestamp(0),
            due,
            counts: Counts::default(),
        };
        sim.open()?;
        Ok(sim)
    }

    fn blobs(&mut self) -> &mut Blobs {
        self.blobs.as_mut().expect("the blob store is open")
    }

    /// Opens the blob store and the pin follower as the runtime does when
    /// it starts: nothing is stamped before the last sweep, the floor is
    /// published, and the follower resumes from its checkpoint. A crash in
    /// the middle of it is recovered from, and the opening tried again.
    fn open(&mut self) -> Result<(), String> {
        let opened = self.try_open();
        if self.struck("opening the blob store")? {
            return Ok(());
        }
        self.blobs = Some(opened.map_err(|e| format!("opening the blob store failed: {e}"))?);
        Ok(())
    }

    fn try_open(&mut self) -> Result<Blobs, String> {
        let file = FileBlobStore::open(
            self.steps.wrap(self.world.disk().dir(BLOB_DIR)),
            BlobConfig::default(),
        )
        .map_err(|e| e.to_string())?;
        let swept = file.swept().map_err(|e| e.to_string())?;
        let engine = self.world.engine_mut();
        engine.set_time(swept);
        let pins = Arc::new(BlobPins::new(1));
        pins.publish(0, engine.assigned().next(), engine.now());
        let reader = self.world.engine().reader().map_err(|e| e.to_string())?;
        let first = self.world.first_held().map_err(|e| e.to_string())?;
        let handle = file.handle().ok_or("the store gave no second handle")?;
        let store: SharedBlobStore = Arc::new(Mutex::new(Box::new(handle)));
        let mut follower =
            BlobPinFollower::new(Arc::new(Inbox), 0, store, reader, pins.clone(), first)
                .map_err(|e| e.to_string())?;
        follower.set_limits(
            self.rng.range(1, 8) as usize,
            self.rng.range(1, 8) as usize,
            self.rng.below(6),
        );
        Ok(Blobs {
            file,
            pins,
            follower,
        })
    }

    /// Takes the counts of the process that is going down. The deliveries
    /// it did not answer are sent again.
    fn close(&mut self) {
        if let Some(blobs) = self.blobs.take() {
            self.counts.pinned += blobs.pins.pinned();
            self.counts.missing += blobs.pins.missing();
        }
        let unanswered = std::mem::take(&mut self.sent);
        self.pending
            .extend(unanswered.into_values().map(|(upload, _)| upload));
    }

    /// Whether the planned crash struck in the middle of what was just
    /// done. If it did, the process died with the disk, and whatever the
    /// operation returned is never seen: the machine is recovered and the
    /// store opened again.
    fn struck(&mut self, what: &str) -> Result<bool, String> {
        if !self.steps.crashed() {
            return Ok(false);
        }
        self.world
            .note(format!("the disk crashed in the middle of {what}"));
        self.counts.torn += 1;
        self.steps = IoSteps::new();
        self.close();
        self.world.crash().map_err(|e| e.to_string())?;
        self.recovered("after a crash in the middle of an operation")?;
        Ok(true)
    }

    /// Crashes the machine and starts again.
    fn crash(&mut self) -> Result<(), String> {
        self.counts.crashes += 1;
        self.close();
        self.world.crash().map_err(|e| e.to_string())?;
        self.recovered("after a crash")
    }

    /// Stops the process and starts it again.
    fn restart(&mut self) -> Result<(), String> {
        self.counts.restarts += 1;
        self.close();
        self.world.restart().map_err(|e| e.to_string())?;
        self.recovered("after a restart")
    }

    /// Opens the blob store once the partition is back, and lets the
    /// clients send at once what is due, the deliveries that were not
    /// answered and those they held while they could not reach it.
    fn recovered(&mut self, when: &str) -> Result<(), String> {
        self.open()?;
        self.cut_off = 0;
        self.deliver();
        self.check_kept(when)
    }

    /// Publishes the partition's floor, as the partition does at every
    /// turn once it has set its time.
    fn publish(&mut self) {
        let engine = self.world.engine();
        let (next, now) = (engine.assigned().next(), engine.now());
        self.blobs().pins.publish(0, next, now);
    }

    fn outcomes(&mut self, outcomes: Vec<(u64, Outcome<Inbox>)>) -> Result<(), String> {
        for (token, outcome) in outcomes {
            let Some((_, plan)) = self.sent.remove(&token) else {
                continue;
            };
            match (plan, &outcome) {
                (_, Outcome::Refused(_)) => self.counts.refused += 1,
                (Plan::InTime, Outcome::Accepted { .. }) => self.counts.in_time += 1,
                (Plan::Late, Outcome::Accepted { .. }) => self.counts.late += 1,
                (Plan::TurnedAway, Outcome::Rejected(_)) => self.counts.turned_away += 1,
                (plan, outcome) => {
                    return Err(format!("a delivery {plan:?} was answered {outcome:?}"));
                }
            }
        }
        Ok(())
    }

    /// Uploads a new message, or now and then one uploaded before, staged
    /// until `blob_ttl` after the later of the clock's time and the latest
    /// floor, and decides what the client does with it.
    fn upload(&mut self) -> Result<(), String> {
        let content = if !self.contents.is_empty() && self.rng.chance(1, 8) {
            self.contents[self.rng.below(self.contents.len() as u64) as usize].clone()
        } else {
            let mut content = format!("message {}\n", self.contents.len()).into_bytes();
            let pad = self.rng.below(2_000) as usize;
            content.resize(content.len() + pad, b'.');
            self.contents.push(content.clone());
            content
        };
        let wall = self.world.clock().wall();
        let blobs = self.blobs();
        let expires = Timestamp(wall.0.max(blobs.pins.latest().0) + TTL);
        let staged = stage(&mut blobs.file, &content, expires);
        // Even an upload cut short may have been staged.
        self.latest = self.latest.max(expires);
        if self.struck("staging an upload")? {
            return Ok(());
        }
        let blob = staged.map_err(|e| format!("staging an upload failed: {e}"))?;
        self.counts.uploads += 1;
        if !self.uploaded.contains(&blob) {
            self.uploaded.push(blob);
        }
        let plan = match self.rng.below(20) {
            0..=9 => Plan::InTime,
            10..=12 => Plan::TurnedAway,
            13..=14 => Plan::Late,
            _ => Plan::Never,
        };
        let at = match plan {
            Plan::Late => Timestamp(expires.0 + 1 + self.rng.below(TTL)),
            _ => Timestamp(wall.0 + self.rng.below(TTL)),
        };
        self.world
            .note(format!("staged {blob:?} until {expires:?}, to be {plan:?}"));
        self.pending.push(Upload {
            blob,
            expires,
            plan,
            at,
        });
        Ok(())
    }

    /// Sends the deliveries that are due. Each is decided at once, stamped
    /// with the engine's time, which after a recovery can be behind the
    /// clock until the next step.
    fn deliver(&mut self) {
        let wall = self.world.clock().wall();
        let stamp = self.world.engine().now();
        let mut at = 0;
        while at < self.pending.len() {
            if self.pending[at].at > wall {
                at += 1;
                continue;
            }
            let upload = self.pending.swap_remove(at);
            let (mailbox, sent) = match upload.plan {
                Plan::Never => continue,
                Plan::TurnedAway => (&b"nobody"[..], Plan::TurnedAway),
                // Whatever the client meant, the stamp says whether the
                // fact is in time.
                Plan::InTime | Plan::Late if stamp <= upload.expires => (&b"box"[..], Plan::InTime),
                Plan::InTime | Plan::Late => (&b"late"[..], Plan::Late),
            };
            let token = self
                .world
                .command(mailbox, None, Command::Deliver(upload.blob));
            self.sent.insert(token, (upload, sent));
        }
    }

    /// One step of the pin follower.
    fn pin(&mut self) -> Result<(), String> {
        let stepped = self.blobs().follower.step();
        if self.struck("pinning")? {
            return Ok(());
        }
        stepped
            .map(drop)
            .map_err(|e| format!("pinning failed: {e}"))
    }

    /// A sweep, if one is due, of at most a few blobs.
    fn sweep(&mut self) -> Result<(), String> {
        let now = self.world.clock().now();
        if now < self.due {
            return Ok(());
        }
        let max = self.rng.range(1, 6) as usize;
        let blobs = self.blobs();
        let horizon = blobs.pins.horizon();
        let swept = blobs.file.sweep(horizon, max);
        if self.struck("a sweep")? {
            return Ok(());
        }
        let removed = swept.map_err(|e| format!("a sweep failed: {e}"))?;
        if removed > 0 {
            self.world
                .note(format!("swept {removed} before {horizon:?}"));
        }
        self.counts.swept += removed as u64;
        self.due = if removed == max {
            now
        } else {
            now + SWEEP_EVERY
        };
        Ok(())
    }

    /// Checks that every blob a fact decided in time names is held, the
    /// facts the engine has decided whether durable yet or not.
    fn check_kept(&mut self, when: &str) -> Result<(), String> {
        self.counts.looks += 1;
        let named: Vec<BlobRef> = self
            .world
            .engine()
            .state()
            .mailboxes
            .get(&b"box"[..])
            .cloned()
            .unwrap_or_default();
        for blob in named {
            let held = self
                .blobs()
                .file
                .contains(&blob)
                .map_err(|e| format!("{when}: looking for {blob:?} failed: {e}"))?;
            if !held {
                return Err(format!(
                    "{when}: a fact decided in time names {blob:?}, and the store does not hold it"
                ));
            }
        }
        Ok(())
    }

    fn step(&mut self) -> Result<(), String> {
        let advance = self.rng.range(10_000, 150_000);
        let outcomes = self.world.advance(advance);
        self.outcomes(outcomes)?;
        self.publish();
        if self.rng.chance(1, 2) {
            self.upload()?;
        }
        if self.cut_off > 0 {
            self.cut_off -= 1;
        } else if self.rng.chance(1, 50) {
            self.cut_off = self.rng.range(20, 100);
        } else {
            self.deliver();
        }
        if self.stalled > 0 {
            self.stalled -= 1;
        } else if self.rng.chance(1, 40) {
            // The follower falls behind for a while, longer than an upload
            // is staged for.
            self.stalled = self.rng.range(10, 80);
        } else if self.rng.chance(1, self.pace) {
            self.pin()?;
        }
        self.sweep()?;
        match self.rng.below(200) {
            0 | 1 => self.crash()?,
            2 => self.restart()?,
            _ => {}
        }
        if self.rng.chance(1, 10) {
            self.check_kept("between two steps")?;
        }
        Ok(())
    }

    /// Lets everything decided reach the log, crashes once more, and then
    /// lets the follower catch up, time pass beyond every expiry and the
    /// sweep run until it has nothing left to do; then checks what is
    /// left.
    fn finish(&mut self) -> Result<(), String> {
        let outcomes = self.world.settle();
        self.outcomes(outcomes)?;
        // The crash planned for an operation of the store, if it has not
        // struck yet, no longer will.
        self.steps = IoSteps::new();
        self.crash()?;
        // What was sent again on the way back up reaches the log.
        let outcomes = self.world.settle();
        self.outcomes(outcomes)?;
        let fail = |e: zr_engine::EngineError| format!("pinning at the end failed: {e}");
        while self.blobs().follower.step().map_err(fail)? {}
        let wall = self.world.clock().wall();
        let beyond = self.latest.0.saturating_sub(wall.0) + 1;
        let outcomes = self.world.advance(beyond);
        self.outcomes(outcomes)?;
        self.publish();
        // The first step may still raise the horizon to an earlier floor.
        for _ in 0..2 {
            self.blobs().follower.step().map_err(fail)?;
        }
        let horizon = self.blobs().pins.horizon();
        if horizon <= self.latest {
            return Err(format!(
                "the horizon is {horizon:?}, not past the latest expiry {:?}",
                self.latest
            ));
        }
        loop {
            let removed = self
                .blobs()
                .file
                .sweep(horizon, 64)
                .map_err(|e| format!("the last sweep failed: {e}"))?;
            self.counts.swept += removed as u64;
            if removed < 64 {
                break;
            }
        }

        let staged = self.blobs().file.staged_blobs();
        if !staged.is_empty() {
            return Err(format!(
                "{} blobs are still staged after the last sweep: {staged:?}",
                staged.len()
            ));
        }
        self.check_kept("at the end")?;
        let named: HashSet<BlobRef> = self
            .world
            .engine()
            .state()
            .mailboxes
            .values()
            .flatten()
            .copied()
            .collect();
        let uploaded = self.uploaded.clone();
        for blob in uploaded {
            let held = self
                .blobs()
                .file
                .contains(&blob)
                .map_err(|e| format!("at the end: {e}"))?;
            if held && !named.contains(&blob) {
                return Err(format!("{blob:?} is named by no fact and still held"));
            }
        }
        let left: Vec<String> = self
            .world
            .disk()
            .dir(BLOB_DIR)
            .list()
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|name| name.starts_with("staged-"))
            .collect();
        if !left.is_empty() {
            return Err(format!("staged files are left: {left:?}"));
        }
        self.world.check().map_err(|e| e.to_string())?;
        self.close();
        Ok(())
    }
}

fn run(seed: u64) -> Result<Counts, String> {
    let mut sim = Sim::new(seed)?;
    let mut result = Ok(());
    for _ in 0..STEPS {
        result = sim.step();
        if result.is_err() {
            break;
        }
    }
    if result.is_ok() {
        result = sim.finish();
    }
    match result {
        Ok(()) => Ok(sim.counts),
        Err(e) => Err(format!(
            "{e}\nThe end of the transcript:\n{}",
            sim.world.tail(40)
        )),
    }
}

#[test]
fn no_fact_decided_in_time_loses_its_blob_and_every_expired_unnamed_upload_is_swept() {
    let seeds = soak_seeds(70_000, SEEDS);
    let count = seeds.len() as u64;
    let started = Instant::now();
    let runs = each(seeds, |seed| run(seed).map_err(|e| (seed, e)));
    let elapsed = started.elapsed();
    let failures: Vec<&(u64, String)> = runs.iter().filter_map(|run| run.as_ref().err()).collect();
    if let Some((seed, first)) = failures.first() {
        for (seed, _) in &failures {
            println!("seed {seed} failed");
        }
        panic!(
            "{} of {count} seeds failed, listed above. The first of them, seed {seed}:\n{first}\n(ZR_SIM_SEED={seed} runs that seed alone)",
            failures.len()
        );
    }
    let total = runs
        .into_iter()
        .flatten()
        .fold(Counts::default(), Counts::add);
    println!("{count} seeds of {STEPS} steps in {elapsed:.1?}: {total}");
    if !one_seed() {
        // Every kind of moment came up, many times.
        for (what, n) in [
            ("uploads delivered in time", total.in_time),
            ("uploads delivered late", total.late),
            ("uploads turned away", total.turned_away),
            ("blobs pinned", total.pinned),
            ("late facts whose blob was swept", total.missing),
            ("blobs swept", total.swept),
            ("crashes", total.crashes),
            ("restarts", total.restarts),
            ("crashes in the middle of an operation", total.torn),
        ] {
            assert!(n >= count / 4, "only {n} {what}: {total}");
        }
    }
}
