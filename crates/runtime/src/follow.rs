//! Follower threads: snapshots, views, sinks and subscriptions catching up,
//! all reading the log behind the partition cores.
//!
//! Everything a follower thread runs for a partition is guarded: an
//! application, a projection, a sink or a store that panics ends neither
//! the thread nor the other followers it runs. What the panic said is
//! written where `Runtime::health` reads it, and what follows depends on
//! what panicked (DX11211 to DX11215):
//!
//! - a view, a sink or the blob pins kept their place, and are given the
//!   same records again after a wait;
//! - the copy that snapshots are taken from starts again from its newest
//!   snapshot, on a single node, and takes its replica out of its group, in
//!   a group;
//! - subscriptions catching up are ended as lagged, and every unsubscribe
//!   that waited on them is answered.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use zr_core::{App, Lsn, PartitionId};
use zr_engine::{CatchUpFollower, EngineError, Follower, Replica};

use crate::catchup::deliver;
use crate::group::{self, StandbyStart};
use crate::load::{CHECKPOINTS, FollowerTables};
use crate::partition::panic_text;
use crate::request::Token;
use crate::scrub::Paced;
use crate::shared::{Shared, later};
use crate::system::{SystemEvent, set_of};

/// How long a follower that failed waits before it tries again.
const RETRY: Duration = Duration::from_millis(100);

/// How long a follower that panicked waits before it is tried again. The
/// wait doubles with every panic that follows before the follower has got
/// past where it was, up to [`PANIC_RETRY_MAX`]: one that panics at the
/// same record every time is then tried, and reported by the panic hook,
/// once a minute and not ten times a second.
const PANIC_RETRY: Duration = Duration::from_millis(100);

/// The longest a follower that panicked waits before it is tried again.
const PANIC_RETRY_MAX: Duration = Duration::from_secs(60);

/// What health calls the copy that snapshots are taken from.
const SNAPSHOTS: &str = "snapshots";

/// What health calls the subscriptions of a partition that catch up.
const CATCH_UP: &str = "catch-up";

/// What health calls the follower thread's own work for a partition, as
/// opposed to the step of one follower.
const THREAD: &str = "follower thread";

/// What health calls the scrub of a partition's log.
const SCRUB: &str = "scrub";
/// The name health gives the feed of system records.
const SYSTEM: &str = "system records";
/// Why a partition 0 of a group without a standby feeds no system records.
const NO_STANDBY: &str = "partition 0 has no standby (snapshots are off, or the application \
     takes none), so this node never holds a fresh copy of the system records: token checks \
     that wait for one are refused";

/// Runs `work`, and returns what a panic in it said.
fn guarded<R>(work: impl FnOnce() -> R) -> Result<R, String> {
    catch_unwind(AssertUnwindSafe(work)).map_err(|payload| panic_text(&*payload))
}

/// When a follower that panicked is tried again.
#[derive(Clone, Copy, Default)]
struct Backoff {
    /// How many times it has panicked without getting past `mark` since.
    panics: u32,
    /// Where it was when it last panicked.
    mark: Lsn,
    until: Option<Instant>,
}

impl Backoff {
    /// Whether it still waits at `now`.
    fn waits(&self, now: Instant) -> bool {
        self.until.is_some_and(|until| now < until)
    }

    /// It panicked at `now`, having got to `at`.
    fn panicked(&mut self, now: Instant, at: Lsn) {
        let wait = PANIC_RETRY
            .saturating_mul(1 << self.panics.min(16))
            .min(PANIC_RETRY_MAX);
        self.panics = self.panics.saturating_add(1);
        self.mark = at;
        self.until = Some(now + wait);
    }

    /// A step went well and left it at `at`. Only once it is past where it
    /// last panicked does the next panic count as a first one again: a
    /// follower that starts over, gets as far as before and panics there
    /// again has not got anywhere.
    fn got_to(&mut self, at: Lsn) {
        if self.panics > 0 && at > self.mark {
            *self = Backoff::default();
        }
    }
}

/// The followers of one partition.
pub(crate) struct PartFollowers<A: App> {
    pub(crate) partition: PartitionId,
    pub(crate) replica: Option<Replica<A>>,
    /// Views and sinks.
    pub(crate) others: Vec<Box<dyn Follower>>,
    /// How far the log has been released.
    pub(crate) released: Lsn,
    /// For a partition of a group: how its standby starts again once its
    /// replica installed a snapshot from a peer.
    pub(crate) restart: Option<StandbyStart<A>>,
    /// The position of the last snapshot installed from a peer that the
    /// standby started again from.
    restarted: Lsn,
    pub(crate) retry_at: Option<Instant>,
    /// Subscriptions catching up. They do not hold the log back: one whose
    /// history is released before it is read lags (D275).
    catch_up: CatchUpFollower<Token<A>>,
    /// While health holds a note of damage that a catch-up met: the highest
    /// position of the damage it noted since the note was put up.
    damage_at: Option<Lsn>,
    /// Edges given an item of a catch-up, to wake.
    touched: Vec<u32>,
    /// When the copy that snapshots are taken from is tried again after a
    /// panic.
    replica_wait: Backoff,
    /// The same for each of `others`.
    waits: Vec<Backoff>,
    /// When the partition's round is tried again after a panic that no
    /// follower's own guard caught.
    broken: Backoff,
    /// Whether the standby of a partition of a group was given up after the
    /// application panicked in it. Its replica leaves the group, and nobody
    /// is handed a copy of it.
    left: bool,
    /// The scrub of the partition's log, if it has one and the scrub is on.
    pub(crate) scrub: Option<Paced>,
    /// For an application with tables: the ends of the queues to the
    /// partition, and when its standby last published a version.
    pub(crate) tables: Option<FollowerTables<A>>,
    /// Partition 0 of a group: the taker of the feed of system records the
    /// standby last handed the whole set to, 0 for none.
    fed: u64,
    /// Whether health was told that partition 0 of a group has no standby
    /// to feed the system records from.
    unfed: bool,
}

impl<A: App> PartFollowers<A> {
    pub(crate) fn new(
        partition: PartitionId,
        catch_up: CatchUpFollower<Token<A>>,
    ) -> PartFollowers<A> {
        PartFollowers {
            partition,
            replica: None,
            others: Vec::new(),
            released: Lsn::ZERO,
            restart: None,
            restarted: Lsn::ZERO,
            retry_at: None,
            catch_up,
            damage_at: None,
            touched: Vec::new(),
            replica_wait: Backoff::default(),
            waits: Vec::new(),
            broken: Backoff::default(),
            left: false,
            scrub: None,
            tables: None,
            fed: 0,
            unfed: false,
        }
    }

    /// Whether it has followers that look at the log on their own, as
    /// opposed to only catching subscriptions up when asked to.
    fn has_followers(&self) -> bool {
        self.replica.is_some() || !self.others.is_empty()
    }

    /// One bounded round of catching subscriptions up: takes the parts the
    /// partition has handed over, hands their items to the subscribers, and
    /// reports the parts that are over. Returns whether anything happened.
    fn catch_up(&mut self, shared: &Shared<A>) -> bool {
        let link = &shared.parts[self.partition as usize].catch_up;
        let mut progress = false;
        for part in link.take_parts() {
            self.catch_up.add(part);
            progress = true;
        }
        if self.catch_up.is_empty() {
            return progress;
        }
        let touched = &mut self.touched;
        let catch_up = &mut self.catch_up;
        let stepped = guarded(|| {
            catch_up.step(&*shared.app, &mut |token, key, position, body| {
                deliver(shared, token, key, position, body, touched)
            })
        });
        match stepped {
            Ok(moved) => {
                progress |= moved;
                // A subscription whose history the log cannot read back
                // ended with that damage. The entry stays until the log no
                // longer holds where the damage is, or another replaces
                // it: a later catch-up that reads elsewhere says nothing of
                // it.
                if let Some((at, damage)) = self.catch_up.take_damage() {
                    self.damage_at = Some(self.damage_at.map_or(at, |was| was.max(at)));
                    self.set_note(shared, CATCH_UP, Some(damage));
                    self.damage_passed(shared);
                }
            }
            Err(text) => {
                // The application panicked while it published what was read,
                // or an edge did while it took an item. What is held for the
                // parts cannot be trusted, so every one of them ends here:
                // its subscriber is told that it lagged, and an unsubscribe
                // that waits on it is answered (DX11212). Nothing tries them
                // again, so health keeps the entry.
                self.catch_up.abandon();
                self.damage_at = None;
                self.set_note(shared, CATCH_UP, Some(format!("panicked: {text}")));
                progress = true;
            }
        }
        for edge in self.touched.drain(..) {
            if let Some(port) = shared.edge(edge) {
                port.wake();
            }
        }
        self.report(shared);
        progress
    }

    /// Reports the parts that are over to the partition, and wakes it.
    fn report(&mut self, shared: &Shared<A>) {
        let part = &shared.parts[self.partition as usize];
        let mut reported = false;
        while let Some(report) = self.catch_up.take_done() {
            part.catch_up.report(report);
            reported = true;
        }
        if reported {
            part.wake();
        }
    }

    /// Ends every part of a catch-up the partition has handed over, as
    /// lagged, while its followers wait after a panic: nobody is left
    /// waiting for a thread that does not read for it.
    fn drop_catch_ups(&mut self, shared: &Shared<A>) {
        let dropped = guarded(|| {
            let link = &shared.parts[self.partition as usize].catch_up;
            for part in link.take_parts() {
                self.catch_up.add(part);
            }
            self.catch_up.abandon();
            self.report(shared);
        });
        if let Err(text) = dropped {
            self.set_note(shared, THREAD, Some(format!("panicked: {text}")));
        }
    }

    /// Writes what is wrong with the follower `name` where health reads it,
    /// in place of what was there for it, or clears it.
    fn set_note(&self, shared: &Shared<A>, name: &str, error: Option<String>) {
        let mut errors = shared
            .follower_errors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        errors
            .retain(|(partition, follower, _)| !(*partition == self.partition && follower == name));
        if let Some(error) = error {
            errors.push((self.partition, name.to_string(), error));
        }
    }

    fn note(&self, shared: &Shared<A>, name: &str, result: &Result<bool, EngineError>) {
        self.set_note(shared, name, result.as_ref().err().map(|e| e.to_string()));
    }

    /// Starts the standby of a partition of a group again from the newest
    /// snapshot on its disk once its replica installed one from a peer: the
    /// log may now start past where the standby got to (D379). Returns
    /// whether it did.
    fn restart(&mut self, shared: &Shared<A>) -> Result<bool, EngineError> {
        let part = &shared.parts[self.partition as usize];
        let (Some(begin), Some(inbox)) = (&self.restart, part.group.get()) else {
            return Ok(false);
        };
        let installed = inbox.installed();
        if installed <= self.restarted {
            return Ok(false);
        }
        self.replica = Some(begin.start()?);
        self.restarted = installed;
        // The new standby watches nothing yet: the feed is handed the
        // whole set again.
        self.fed = 0;
        Ok(true)
    }

    /// The application panicked in the copy that snapshots are taken from:
    /// while it applied a record, took a snapshot or was restored from one.
    fn replica_panicked(&mut self, shared: &Shared<A>, now: Instant, text: String) {
        let part = &shared.parts[self.partition as usize];
        if let Some(inbox) = part.group.get() {
            // In a group the copy is the standby, which the next primary's
            // engine is copied from. Nothing is built on what a panic left
            // of it: the replica leaves its group, which goes on with the
            // others, as it does when the application panics on the
            // partition's own thread (D356, DX11211).
            self.replica = None;
            self.restart = None;
            self.left = true;
            inbox.standby_failed(format!("the application panicked in the standby: {text}"));
            part.wake();
            return;
        }
        // On a single node the copy is only ever saved. A copy that holds
        // half a record is never saved (DX11210); it starts again from its
        // newest snapshot at the next try, as it would after a restart
        // (DX11211).
        let at = self
            .replica
            .as_ref()
            .map_or(Lsn::ZERO, |replica| replica.core().applied());
        self.replica_wait.panicked(now, at);
        self.set_note(shared, SNAPSHOTS, Some(format!("panicked: {text}")));
    }

    /// One bounded round of work for the copy that snapshots are taken
    /// from. Returns whether it got further and whether it failed.
    fn step_replica(&mut self, shared: &Shared<A>, now: Instant) -> (bool, bool) {
        if self.replica_wait.waits(now) {
            return (false, false);
        }
        let Some(replica) = &mut self.replica else {
            return (false, false);
        };
        let stepped = guarded(|| {
            if replica.is_poisoned() {
                replica.rebuild()?;
            }
            replica.step()
        });
        let result = match stepped {
            Ok(result) => result,
            Err(text) => {
                self.replica_panicked(shared, now, text);
                return (false, false);
            }
        };
        let unsupported = replica.is_unsupported();
        let at = replica.core().applied();
        self.note(shared, SNAPSHOTS, &result);
        if unsupported {
            // The application takes no snapshots. Its partitions replay
            // their whole log when they open, and the log is kept.
            self.replica = None;
        }
        match result {
            Ok(moved) => {
                self.replica_wait.got_to(at);
                (moved, false)
            }
            Err(_) => (false, true),
        }
    }

    /// Whether a shutdown left this thread running. Once the call it was
    /// held in has returned, it does no more for the partition: it steps
    /// no follower, releases none of the log, and takes no snapshot.
    fn left_at_shutdown(&self, shared: &Shared<A>) -> bool {
        shared.parts[self.partition as usize].are_followers_left()
    }

    /// One bounded round of work for every follower of the partition.
    /// Returns whether any of them got further.
    fn step(&mut self, shared: &Shared<A>, now: Instant) -> bool {
        if self.left_at_shutdown(shared) {
            return false;
        }
        let mut progress = false;
        let mut failed = false;
        match guarded(|| self.restart(shared)) {
            Ok(Ok(started)) => progress |= started,
            Ok(Err(e)) => {
                self.note(shared, SNAPSHOTS, &Err(e));
                self.retry_at = Some(Instant::now() + RETRY);
                return false;
            }
            Err(text) => {
                self.replica_panicked(shared, now, text);
                return false;
            }
        }
        let (moved, erred) = self.step_replica(shared, now);
        progress |= moved;
        failed |= erred;
        if self.partition == 0 && shared.parts[0].group.get().is_some() {
            progress |= self.feed_system(shared);
        }
        if let (Some(tables), Some(replica)) = (&mut self.tables, &self.replica) {
            // The versions the standby publishes, and the copy the engine
            // asks for after a breach.
            let (moved, note) = tables.step(shared, replica, now);
            progress |= moved;
            if let Some(note) = note {
                self.set_note(shared, CHECKPOINTS, note);
            }
        }
        if let (Some(replica), Some(inbox)) = (
            &self.replica,
            shared.parts[self.partition as usize].group.get(),
        ) && inbox.saved(replica.newest())
        {
            // A partition of a group learns of the snapshot, which lets its
            // log go and which it can send a peer (D366).
            shared.parts[self.partition as usize].wake();
        }
        if self.waits.len() != self.others.len() {
            self.waits.resize(self.others.len(), Backoff::default());
        }
        for at in 0..self.others.len() {
            if self.left_at_shutdown(shared) {
                break;
            }
            if self.waits[at].waits(now) {
                continue;
            }
            let follower = &mut self.others[at];
            let stepped = guarded(|| follower.step());
            let name = follower.name().to_string();
            let settled = follower.settled();
            match stepped {
                Ok(result) => {
                    self.note(shared, &name, &result);
                    match result {
                        Ok(moved) => {
                            progress |= moved;
                            self.waits[at].got_to(settled);
                        }
                        Err(_) => failed = true,
                    }
                }
                Err(text) => {
                    // A view, a sink or the blob pins: it kept its place,
                    // as after an error, and is given the same records
                    // again once it has waited (DX11213).
                    self.waits[at].panicked(now, settled);
                    self.set_note(shared, &name, Some(format!("panicked: {text}")));
                }
            }
        }
        self.release(shared);
        self.retry_at = failed.then(|| Instant::now() + RETRY);
        progress
    }

    /// Partition 0 of a group: hands the feed of system records what the
    /// standby applied, which is what the group committed, in order: the
    /// whole set first, and again after the standby started over; then
    /// tells where the standby got to, which with the time the replica
    /// last confirmed says until when the copy is fresh ([`crate::system`]).
    /// A single node's feed is its partition's own.
    fn feed_system(&mut self, shared: &Shared<A>) -> bool {
        let system = &shared.system;
        let Some(generation) = system.feeding() else {
            if self.fed != 0
                && let Some(replica) = &mut self.replica
            {
                // Nobody takes them: what was kept for the last taker goes.
                let _ = replica.take_system();
            }
            return false;
        };
        let Some(replica) = &mut self.replica else {
            if !self.unfed {
                self.unfed = true;
                self.set_note(shared, SYSTEM, Some(NO_STANDBY.to_string()));
            }
            return false;
        };
        let mut moved = false;
        if generation != self.fed {
            replica.watch_system();
            let _ = replica.take_system();
            system.push(
                generation,
                set_of(replica.core().system(), replica.core().applied()),
            );
            self.fed = generation;
            moved = true;
        } else {
            let (rebuilt, applied) = replica.take_system();
            if rebuilt {
                // The set holds what the records applied since hold.
                system.push(
                    generation,
                    set_of(replica.core().system(), replica.core().applied()),
                );
                moved = true;
            } else {
                for applied in applied {
                    system.push(generation, SystemEvent::Applied(applied));
                    moved = true;
                }
            }
        }
        system.standby_at(replica.core().applied());
        moved
    }

    /// Lets the log drop what no follower needs any more.
    fn release(&mut self, shared: &Shared<A>) {
        if self.left_at_shutdown(shared) {
            return;
        }
        let Some(replica) = &mut self.replica else {
            return;
        };
        // In a group, a view or a sink that the log no longer reaches back
        // to, after a snapshot from a peer was installed past it, can never
        // catch up: it holds nothing back (D380).
        let first = self.restart.as_ref().map_or(Lsn::ZERO, |r| r.first());
        let others = self
            .others
            .iter()
            .map(|f| f.settled())
            .filter(|at| at.next() >= first)
            .min()
            .unwrap_or(Lsn(u64::MAX));
        let upto = replica.settled().min(others);
        if upto <= self.released {
            return;
        }
        let result = replica.release(others).map(|()| true);
        if self.left_at_shutdown(shared) {
            // A release that the halt ended is not told of: health says
            // already that the thread was left.
            return;
        }
        self.note(shared, "log release", &result);
        if result.is_ok() {
            self.released = upto;
            self.damage_passed(shared);
        }
    }

    /// Takes down the note of damage a catch-up met once the log no longer
    /// holds the position of any damage it noted: what a catch-up could
    /// meet there is gone, and a resume from before it lags instead. Only
    /// a release moves where the log starts. The position kept is where
    /// the damage was met; for a batch that runs past where the next
    /// segment starts it is that start, so the note goes once the segment
    /// after the damaged one goes too.
    fn damage_passed(&mut self, shared: &Shared<A>) {
        if let Some(at) = self.damage_at
            && self.catch_up.first().is_some_and(|first| first > at)
        {
            self.damage_at = None;
            self.set_note(shared, CATCH_UP, None);
        }
    }

    /// Everything the thread does for the partition in one turn. Returns
    /// whether anything got further.
    fn round(&mut self, shared: &Shared<A>, now: Instant, stopping: bool) -> bool {
        // A follower that failed and waits to try again holds up no
        // subscriber.
        let mut progress = self.catch_up(shared);
        if self.left_at_shutdown(shared) {
            return progress;
        }
        if !stopping && self.retry_at.is_some_and(|at| now < at) {
            self.scrub(shared, stopping);
            return progress;
        }
        if !self.left {
            // A partition of a group that is to build its engine waits for
            // a copy of the standby.
            let partition = self.partition;
            let standby = self.replica.as_mut();
            match guarded(|| group::answer_copy(shared, partition, standby)) {
                Ok(moved) => progress |= moved,
                Err(text) => self.replica_panicked(shared, now, text),
            }
        }
        progress |= self.step(shared, now);
        // Last, so that the followers' work never waits for a step of it.
        // It is not counted as progress: the thread sleeps until it is due.
        self.scrub(shared, stopping);
        progress
    }

    /// A step of the scrub of the partition's log, if one is due. A scrub
    /// that panics is given up, and health says so. The step is timed from
    /// when it begins, not from when the round did, so that the time it is
    /// paid for is not cut short.
    fn scrub(&mut self, shared: &Shared<A>, stopping: bool) {
        if stopping {
            return;
        }
        let Some(scrub) = self.scrub.as_mut() else {
            return;
        };
        let counts = &shared.parts[self.partition as usize].scrub;
        if let Err(text) = guarded(|| scrub.run(Instant::now(), counts)) {
            self.scrub = None;
            self.set_note(shared, SCRUB, Some(format!("panicked: {text}")));
        }
    }

    /// When the scrub's next step is due, if it has one.
    fn scrub_due(&self) -> Option<Instant> {
        self.scrub.as_ref().map(Paced::due)
    }

    /// The round panicked where no follower's own guard caught it. The
    /// partition's followers wait before they are tried again, and what the
    /// thread held for subscriptions catching up is let go (DX11215).
    fn broke(&mut self, shared: &Shared<A>, now: Instant, text: String) {
        self.broken.panicked(now, Lsn::ZERO);
        self.set_note(shared, THREAD, Some(format!("panicked: {text}")));
        self.drop_catch_ups(shared);
    }

    /// The last thing a follower does: a snapshot of where it has got to, so
    /// that the next start has little to replay. A thread a shutdown left
    /// running takes none.
    fn finish(&mut self, shared: &Shared<A>) {
        if !shared.cfg.snapshot_on_shutdown || self.left_at_shutdown(shared) {
            return;
        }
        // A copy that the application panicked in is not saved: the next
        // start replays from the snapshot before.
        if let Some(replica) = &mut self.replica
            && !replica.is_poisoned()
        {
            match guarded(|| replica.save()) {
                Ok(result) => self.note(shared, SNAPSHOTS, &result),
                Err(text) => self.set_note(shared, SNAPSHOTS, Some(format!("panicked: {text}"))),
            }
        }
        self.release(shared);
    }
}

/// A rest in a follower whose write is in flight that returned sooner than
/// this did nothing to wait: the store cannot wait for its write.
const QUICK: Duration = Duration::from_micros(1);

/// Rests the thread for `timeout` at most, in the first follower whose write
/// is in flight among those the next round steps, until its write may have
/// landed: the store that writes it wakes the thread when it does. Returns
/// false, having not rested, if no such follower is found.
///
/// `quick` says whether the last rest in a follower returned at once, and
/// the round after it did nothing: then the thread does not rest in a
/// follower again, as it would spin, but sleeps for the idle time at most,
/// as it does when idle, and is woken as it is then.
fn rest_in_flight<A: App>(
    parts: &mut [PartFollowers<A>],
    shared: &Shared<A>,
    now: Instant,
    stopping: bool,
    timeout: Duration,
    quick: &mut bool,
) -> bool {
    for part in parts.iter_mut() {
        if part.left_at_shutdown(shared)
            || part.broken.waits(now)
            || (!stopping && part.retry_at.is_some_and(|at| now < at))
        {
            continue;
        }
        let waits = &part.waits;
        let Some(at) = part.others.iter().enumerate().position(|(at, follower)| {
            !waits.get(at).is_some_and(|wait| wait.waits(now)) && follower.in_flight()
        }) else {
            continue;
        };
        if std::mem::take(quick) {
            std::thread::park_timeout(timeout.min(shared.cfg.follower_idle));
            return true;
        }
        let follower = &mut part.others[at];
        let began = Instant::now();
        let waited = guarded(|| follower.wait(timeout));
        *quick = began.elapsed() < QUICK;
        if let Err(text) = waited {
            // As a step that panics: the follower keeps its place, and is
            // stepped again once it has waited.
            let settled = follower.settled();
            let name = follower.name().to_string();
            if part.waits.len() <= at {
                part.waits.resize(at + 1, Backoff::default());
            }
            part.waits[at].panicked(now, settled);
            part.set_note(shared, &name, Some(format!("panicked: {text}")));
        }
        return true;
    }
    *quick = false;
    false
}

/// The body of a follower thread.
pub(crate) fn run<A: App>(shared: Arc<Shared<A>>, mut parts: Vec<PartFollowers<A>>) {
    for part in &parts {
        let _ = shared.parts[part.partition as usize]
            .catch_up
            .follower
            .set(std::thread::current());
    }
    let mut deadline = None;
    // Whether the last rest in a follower whose write is in flight returned
    // at once, and nothing has got further since.
    let mut quick = false;
    loop {
        let stopping = shared.workers_stop.load(Ordering::SeqCst);
        let now = Instant::now();
        let mut progress = false;
        for part in &mut parts {
            if part.broken.waits(now) {
                part.drop_catch_ups(&shared);
                // The scrub has a guard of its own, and goes on.
                part.scrub(&shared, stopping);
                continue;
            }
            match guarded(|| part.round(&shared, now, stopping)) {
                Ok(moved) => progress |= moved,
                Err(text) => part.broke(&shared, now, text),
            }
        }
        if progress {
            quick = false;
        }
        if stopping {
            // The partitions have left. Read what they wrote last, but do
            // not hold the shutdown up for long: for the grace at most, and
            // never past the time the shutdown set before it told the
            // followers to stop, the end of its grace, a second before it
            // stops waiting for them.
            let deadline = *deadline.get_or_insert_with(|| {
                let own = later(now, shared.cfg.shutdown_grace);
                shared.followers_by.get().map_or(own, |by| own.min(*by))
            });
            // The clock is read again: a round can be long, and the one
            // after it would end past the deadline.
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            // A follower whose write is in flight has not got as far as it
            // has read: the shutdown waits for the write to land, or for
            // the deadline.
            if !progress
                && !rest_in_flight(&mut parts, &shared, now, true, deadline - now, &mut quick)
            {
                break;
            }
            continue;
        }
        if !progress {
            let looking = parts
                .iter()
                .any(|part| part.has_followers() || !part.catch_up.is_empty());
            // The sleep ends when a scrub's next step is due, if not before.
            // A version of the tables due before the idle sleep ends, at the
            // floor while a reader waits, shortens it too.
            let now = Instant::now();
            let scrub = parts
                .iter()
                .filter_map(PartFollowers::scrub_due)
                .min()
                .map(|due| due.saturating_duration_since(now));
            let tables = parts
                .iter()
                .filter_map(|part| part.tables.as_ref()?.due())
                .min()
                .map(|due| due.saturating_duration_since(now));
            let idle = shared.cfg.follower_idle;
            let due = scrub.into_iter().chain(tables).min();
            let sleep = match (looking || tables.is_some(), due) {
                (true, due) => Some(due.map_or(idle, |due| due.min(idle))),
                (false, Some(due)) => Some(due),
                // Nothing reads the log until a partition hands over a part
                // of a catch-up, and it wakes this thread when it does.
                (false, None) => None,
            };
            // A follower whose write is in flight is woken by the write as
            // it lands, so the thread rests there for as long as it would
            // sleep, and is woken by whichever comes first: the write, or
            // what wakes it when it sleeps.
            let rested = sleep.is_some_and(|sleep| {
                rest_in_flight(&mut parts, &shared, now, false, sleep, &mut quick)
            });
            if !rested {
                match sleep {
                    Some(sleep) => std::thread::park_timeout(sleep),
                    None => std::thread::park(),
                }
            }
        }
    }
    for part in &mut parts {
        if let Err(text) = guarded(|| part.finish(&shared)) {
            part.set_note(&shared, THREAD, Some(format!("panicked: {text}")));
        }
    }
}
