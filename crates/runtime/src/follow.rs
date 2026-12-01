//! Follower threads: snapshots, views, sinks and subscriptions catching up,
//! all reading the log behind the partition cores.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use zr_core::{App, Lsn, PartitionId};
use zr_engine::{CatchUpFollower, EngineError, Follower, Replica};

use crate::catchup::deliver;
use crate::group;
use crate::request::Token;
use crate::shared::Shared;

/// How long a follower that failed waits before it tries again.
const RETRY: Duration = Duration::from_millis(100);

/// The followers of one partition.
pub(crate) struct PartFollowers<A: App> {
    pub(crate) partition: PartitionId,
    pub(crate) replica: Option<Replica<A>>,
    /// Views and sinks.
    pub(crate) others: Vec<Box<dyn Follower>>,
    /// How far the log has been released.
    pub(crate) released: Lsn,
    pub(crate) retry_at: Option<Instant>,
    /// Subscriptions catching up. They do not hold the log back: one whose
    /// history is released before it is read lags (DX0306).
    catch_up: CatchUpFollower<Token<A>>,
    /// Edges given an item of a catch-up, to wake.
    touched: Vec<u32>,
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
            retry_at: None,
            catch_up,
            touched: Vec::new(),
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
        progress |= self
            .catch_up
            .step(&*shared.app, &mut |token, key, position, body| {
                deliver(shared, token, key, position, body, touched)
            });
        for edge in self.touched.drain(..) {
            if let Some(port) = shared.edge(edge) {
                port.wake();
            }
        }
        let mut reported = false;
        while let Some(report) = self.catch_up.take_done() {
            link.report(report);
            reported = true;
        }
        if reported {
            shared.parts[self.partition as usize].wake();
        }
        progress
    }

    fn note(&self, shared: &Shared<A>, name: &str, result: &Result<bool, EngineError>) {
        let mut errors = shared
            .follower_errors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        errors
            .retain(|(partition, follower, _)| !(*partition == self.partition && follower == name));
        if let Err(error) = result {
            errors.push((self.partition, name.to_string(), error.to_string()));
        }
    }

    /// One bounded round of work for every follower of the partition.
    /// Returns whether any of them got further.
    fn step(&mut self, shared: &Shared<A>) -> bool {
        let mut progress = false;
        let mut failed = false;
        if let Some(replica) = &mut self.replica {
            let result = replica.step();
            let unsupported = replica.is_unsupported();
            self.note(shared, "snapshots", &result);
            match result {
                Ok(moved) => progress |= moved,
                Err(_) => failed = true,
            }
            if unsupported {
                // The application takes no snapshots. Its partitions replay
                // their whole log when they open, and the log is kept.
                self.replica = None;
            }
        }
        for at in 0..self.others.len() {
            let result = self.others[at].step();
            let name = self.others[at].name().to_string();
            self.note(shared, &name, &result);
            match result {
                Ok(moved) => progress |= moved,
                Err(_) => failed = true,
            }
        }
        self.release(shared);
        self.retry_at = failed.then(|| Instant::now() + RETRY);
        progress
    }

    /// Lets the log drop what no follower needs any more.
    fn release(&mut self, shared: &Shared<A>) {
        let Some(replica) = &mut self.replica else {
            return;
        };
        let others = self
            .others
            .iter()
            .map(|f| f.settled())
            .min()
            .unwrap_or(Lsn(u64::MAX));
        let upto = replica.settled().min(others);
        if upto <= self.released {
            return;
        }
        let result = replica.release(others).map(|()| true);
        self.note(shared, "log release", &result);
        if result.is_ok() {
            self.released = upto;
        }
    }

    /// The last thing a follower does: a snapshot of where it has got to, so
    /// that the next start has little to replay.
    fn finish(&mut self, shared: &Shared<A>) {
        if !shared.cfg.snapshot_on_shutdown {
            return;
        }
        if let Some(replica) = &mut self.replica {
            let result = replica.save();
            self.note(shared, "snapshots", &result);
        }
        self.release(shared);
    }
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
    loop {
        let stopping = shared.workers_stop.load(Ordering::SeqCst);
        let now = Instant::now();
        let mut progress = false;
        for part in &mut parts {
            // A follower that failed and waits to try again holds up no
            // subscriber.
            progress |= part.catch_up(&shared);
            if !stopping && part.retry_at.is_some_and(|at| now < at) {
                continue;
            }
            // A partition of a group that is to build its engine waits for
            // a copy of the standby.
            progress |= group::answer_copy(&shared, part.partition, part.replica.as_mut());
            progress |= part.step(&shared);
        }
        if stopping {
            // The partitions have left. Read what they wrote last, but do
            // not hold the shutdown up for long.
            let deadline = *deadline.get_or_insert(now + shared.cfg.shutdown_grace);
            if !progress || now >= deadline {
                break;
            }
            continue;
        }
        if !progress {
            let looking = parts
                .iter()
                .any(|part| part.has_followers() || !part.catch_up.is_empty());
            if looking {
                std::thread::park_timeout(shared.cfg.follower_idle);
            } else {
                // Nothing reads the log until a partition hands over a part
                // of a catch-up, and it wakes this thread when it does.
                std::thread::park();
            }
        }
    }
    for part in &mut parts {
        part.finish(&shared);
    }
}
