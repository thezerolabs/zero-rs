//! Subscriptions that catch up from the log: what a partition and its
//! follower thread hand each other, and how the follower hands items to a
//! subscriber.
//!
//! The partition hands out a part of a catch-up only after it has delivered
//! everything the engine released before it, the subscription's
//! `Subscribed` included. The follower hands every item of a part to the
//! subscriber before it reports, and the partition takes the report, and
//! releases what comes after the part, only then. Each step happens after
//! the one before it, and the edge queues and subscription streams keep the
//! order in which items are put in, so the subscriber gets them in order
//! (D270).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::thread::Thread;

use bytes::Bytes;
use zr_core::{App, Lsn, Place, Promise, Release};
use zr_engine::{CatchUp, CaughtUp, Delivery, Outcome};

use crate::edge::{EdgeEvent, EdgeRelease};
use crate::request::{Stamped, Token};
use crate::shared::Shared;

/// A report on a part of a catch-up, as the engine takes it.
pub(crate) type Report = (u64, Lsn, CaughtUp);

/// What one partition and the follower thread that serves it hand each
/// other. Both lists hold at most one entry for each catch-up or check of the
/// log in flight, so they are bounded by `max_catching_up`.
pub(crate) struct CatchUpLink<A: App> {
    parts: Mutex<Vec<CatchUp<Stamped<A>>>>,
    reports: Mutex<Vec<Report>>,
    /// Whether `reports` or `mismatches` has pending updates. The partition
    /// looks at it on every turn and before it sleeps.
    has_reports: AtomicBool,
    /// Emitted catch-up topic mismatches waiting to be folded into
    /// `EngineStats::publish_topic_mismatches`.
    mismatches: AtomicU64,
    /// The follower thread, woken when there is a part for it.
    pub(crate) follower: OnceLock<Thread>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl<A: App> CatchUpLink<A> {
    pub(crate) fn new() -> CatchUpLink<A> {
        CatchUpLink {
            parts: Mutex::new(Vec::new()),
            reports: Mutex::new(Vec::new()),
            has_reports: AtomicBool::new(false),
            mismatches: AtomicU64::new(0),
            follower: OnceLock::new(),
        }
    }

    /// The partition's side: hands parts to the follower thread and wakes
    /// it.
    pub(crate) fn hand_over(&self, more: impl IntoIterator<Item = CatchUp<Stamped<A>>>) {
        lock(&self.parts).extend(more);
        if let Some(thread) = self.follower.get() {
            thread.unpark();
        }
    }

    /// The follower's side: the parts handed over since it last looked.
    pub(crate) fn take_parts(&self) -> Vec<CatchUp<Stamped<A>>> {
        let mut parts = lock(&self.parts);
        if parts.is_empty() {
            return Vec::new();
        }
        std::mem::take(&mut *parts)
    }

    /// The follower's side: reports back. The caller wakes the partition.
    pub(crate) fn report(&self, report: Report) {
        let mut reports = lock(&self.reports);
        reports.push(report);
        self.has_reports.store(true, Ordering::SeqCst);
    }

    /// Whether there are reports for the partition to take.
    pub(crate) fn has_reports(&self) -> bool {
        self.has_reports.load(Ordering::SeqCst)
    }

    /// The partition's side: the reports that have come back.
    pub(crate) fn take_reports(&self) -> Vec<Report> {
        let mut reports = lock(&self.reports);
        self.has_reports.store(false, Ordering::SeqCst);
        std::mem::take(&mut *reports)
    }

    /// The follower's side: adds catch-up topic placement-key mismatches for
    /// the partition to fold into its engine counters.
    pub(crate) fn add_mismatches(&self, count: u64) {
        if count > 0 {
            self.mismatches.fetch_add(count, Ordering::SeqCst);
            self.has_reports.store(true, Ordering::SeqCst);
        }
    }

    /// The partition's side: drains catch-up topic placement-key mismatches.
    pub(crate) fn take_mismatches(&self) -> u64 {
        self.mismatches.swap(0, Ordering::SeqCst)
    }
}

/// Offers one item of a catch-up to its subscriber. Edges that were given
/// something are added to `touched`, to be woken.
pub(crate) fn deliver<A: App>(
    shared: &Shared<A>,
    stamped: &Stamped<A>,
    key: &Bytes,
    place: Place,
    body: &Bytes,
    touched: &mut Vec<u32>,
) -> Delivery {
    let outcome = || Outcome::Push {
        key: key.clone(),
        place,
        body: body.clone(),
    };
    match &stamped.token {
        // Calls never subscribe.
        Token::Slot { .. } => Delivery::Gone,
        Token::Stream(tx) => tx.stream.offer_early(outcome()),
        Token::Edge {
            edge,
            generation,
            conn,
            request,
        } => {
            let Some(port) = shared.edge(*edge) else {
                return Delivery::Gone;
            };
            if port.closed.load(Ordering::Relaxed) {
                return Delivery::Gone;
            }
            let event = EdgeEvent::Outcome {
                conn: *conn,
                request: *request,
                outcome: outcome(),
            };
            let pos = place.position();
            let incarnation = shared.parts[pos.partition as usize]
                .incarnation
                .load(Ordering::Acquire);
            let released = EdgeRelease {
                incarnation,
                release: Release {
                    promise: Promise::Durable,
                    durable_through: pos.lsn,
                },
            };
            match port.early_item_released_gen(*generation, event, Some(released)) {
                Ok(()) => {
                    if !touched.contains(edge) {
                        touched.push(*edge);
                    }
                    Delivery::Taken
                }
                Err(_) => Delivery::Full,
            }
        }
    }
}
