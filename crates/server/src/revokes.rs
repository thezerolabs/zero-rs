//! Revokes and retired keys kept in the log of partition 0, so that a
//! restart, another node of the group or a failover keeps them.
//!
//! The server writes a system record ([`zr_runtime::System`]) for each
//! revoke, unrevoke and retired key, and its one reader of what partition 0
//! applies, the feed thread, hands every record to the checks of every
//! edge, in the order of the log, as each node's copy of partition 0
//! applies it. A call that wrote one returns once the feed thread has
//! handed it to every edge of this node.
//!
//! At the start the checks of every edge are given the whole set the copy
//! holds before any edge runs, so the first connection meets every revoke
//! in force. From then on the token checks vouch for a credential only
//! while the copy is fresh ([`zr_gateway::Freshness`]): the feed thread
//! moves the time the edges read only once every edge has taken everything
//! handed out before it.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use mio::Waker;
use zr_core::{Lsn, Nanos, Refusal, RefusalCode, Timestamp};
use zr_gateway::{Checks, Freshness, Hold, RetireKey, Revocation, Unrevoke};
use zr_io::{Clock, SystemClock};
use zr_runtime::{System, SystemEvent, SystemFeed};

use crate::server::{Applied, CHANGE_WAIT, ChangeError, Delivery, Shared};

/// The kind of a system record that revokes token ids: each key is an id
/// of sixteen bytes, each end the end of its hold, zero to take it again.
pub(crate) const KIND_REVOKE: u8 = 1;
/// The kind of a system record that retires keys: each key is a key's id,
/// four bytes little-endian; nothing else of the key is written.
pub(crate) const KIND_RETIRE: u8 = 2;

/// The retry hint of a token check refused while this node's copy of the
/// revokes is not fresh.
const UNFRESH_RETRY_MS: u32 = 1_000;

/// How long a start waits for the copy's whole set, and on a group for the
/// copy to be fresh, before the edges start: no longer, since a start never
/// fails on it. The token checks refuse until the copy is fresh.
const START_WAIT: Duration = Duration::from_secs(2);

/// How long the feed thread waits for the feed at a time: also how soon it
/// sees that the server stops.
const FEED_WAIT: Duration = Duration::from_millis(50);

/// How many records' outcomes the feed thread keeps for the calls that
/// wait for them.
const KEPT: usize = 1_024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the edges were handed, as the feed thread keeps it.
#[derive(Default)]
struct Fed {
    /// The position of the last record handed to every edge, or covered by
    /// a set handed to them.
    through: Lsn,
    /// What became of each record handed out, by position: a set by the
    /// position it holds through.
    outcomes: VecDeque<(Lsn, Result<Applied, ChangeError>)>,
    /// The ids revoked through the feed, each with the end handed out.
    held: BTreeMap<[u8; 16], Timestamp>,
    /// The keys retired through the feed.
    retired: BTreeSet<u32>,
}

/// The revokes of a server whose token checks keep them in the log.
pub(crate) struct Revokes {
    system: System,
    /// How long the checks go on taking a credential, together; `None` if
    /// no check takes a revoke, and then a revoke is not written.
    pub(crate) revocation: Option<Revocation>,
    /// [`ServerConfig::clock_skew`](crate::ServerConfig::clock_skew), in
    /// nanoseconds.
    pub(crate) skew: u64,
    /// The time, on the edges' clock, before which the edges may vouch for
    /// a credential: what every token check's [`Freshness`] reads.
    word: Arc<AtomicU64>,
    fed: Mutex<Fed>,
    moved: Condvar,
}

/// The change the checks are handed for an entry of a system record, if
/// it is one the server writes.
fn change_of(kind: u8, key: &[u8], end: Timestamp) -> Option<Arc<dyn Any + Send + Sync>> {
    match kind {
        KIND_REVOKE => {
            let id: [u8; 16] = key.try_into().ok()?;
            if end == Timestamp(0) {
                Some(Arc::new(Unrevoke::new(id)))
            } else {
                Some(Arc::new(Hold::new(id, end)))
            }
        }
        KIND_RETIRE if end != Timestamp(0) => {
            let key: [u8; 4] = key.try_into().ok()?;
            Some(Arc::new(RetireKey::new(u32::from_le_bytes(key))))
        }
        _ => None,
    }
}

impl Fed {
    /// Keeps what an entry handed out leaves the edges holding.
    fn note(&mut self, kind: u8, key: &[u8], end: Timestamp) {
        match kind {
            KIND_REVOKE => {
                if let Ok(id) = <[u8; 16]>::try_from(key) {
                    if end == Timestamp(0) {
                        self.held.remove(&id);
                    } else {
                        let held = self.held.entry(id).or_insert(end);
                        *held = (*held).max(end);
                    }
                }
            }
            KIND_RETIRE => {
                if let Ok(key) = <[u8; 4]>::try_from(key) {
                    self.retired.insert(u32::from_le_bytes(key));
                }
            }
            _ => {}
        }
    }

    fn outcome(&mut self, at: Lsn, outcome: Result<Applied, ChangeError>) {
        if self.outcomes.len() == KEPT {
            self.outcomes.pop_front();
        }
        self.outcomes.push_back((at, outcome));
        self.through = self.through.max(at);
    }
}

impl Revokes {
    /// Takes the feed of `system` for a server whose checks take a
    /// [`Freshness`] reading `word`, and gives each edge's `checks` the
    /// whole set the copy holds, before any edge runs. Waits up to
    /// [`START_WAIT`] for the set and for the copy to be fresh, and moves
    /// `word` if it is. Returns `None` if another holds the feed.
    pub(crate) fn start(
        system: System,
        revocation: Option<Revocation>,
        skew: u64,
        word: Arc<AtomicU64>,
        checks: &mut [Checks],
        clock: &SystemClock,
    ) -> Option<(Revokes, SystemFeed, Nanos)> {
        let mut feed = system.feed()?;
        let revokes = Revokes {
            system,
            revocation,
            skew,
            word,
            fed: Mutex::new(Fed::default()),
            moved: Condvar::new(),
        };
        let deadline = Instant::now() + START_WAIT;
        let mut events = Vec::new();
        let mut fresh = 0;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let (until, more) = feed.next(left);
            fresh = until.max(fresh);
            events.extend(more);
            let set = events.iter().any(|e| matches!(e, SystemEvent::Set { .. }));
            if (set && fresh != 0) || left.is_zero() {
                break;
            }
        }
        let wall = clock.wall();
        let mut fed = lock(&revokes.fed);
        let mut seen_set = false;
        for event in &events {
            let (at, entries, set) = match event {
                SystemEvent::Set { through, entries } => (*through, entries.clone(), true),
                SystemEvent::Applied(applied) => (
                    applied.lsn,
                    applied
                        .entries
                        .iter()
                        .map(|(key, end)| (applied.kind, key.clone(), *end))
                        .collect(),
                    false,
                ),
                _ => continue,
            };
            let mut outcome = Applied {
                edges: checks.len(),
                ..Applied::default()
            };
            for (kind, key, end) in &entries {
                if let Some(change) = change_of(*kind, key, *end) {
                    for checks in checks.iter_mut() {
                        outcome.checks += checks.change(&*change, wall).applied;
                    }
                    fed.note(*kind, key, *end);
                }
            }
            if set && seen_set {
                let kept: BTreeSet<&[u8]> = entries
                    .iter()
                    .filter(|(kind, key, end)| {
                        *kind == KIND_REVOKE
                            && *end != Timestamp(0)
                            && change_of(*kind, key, *end).is_some()
                    })
                    .map(|(_, key, _)| &key[..])
                    .collect();
                let gone: Vec<[u8; 16]> = fed
                    .held
                    .keys()
                    .filter(|id| !kept.contains(&id[..]))
                    .copied()
                    .collect();
                for id in gone {
                    let unrevoke = Unrevoke::new(id);
                    for checks in checks.iter_mut() {
                        outcome.checks += checks.change(&unrevoke, wall).applied;
                    }
                    fed.note(KIND_REVOKE, &id, Timestamp(0));
                }
            }
            seen_set |= set;
            fed.outcome(at, Ok(outcome));
        }
        drop(fed);
        revokes.publish(fresh, clock);
        Some((revokes, feed, fresh))
    }

    /// Moves the time the edges read to what `fresh`, on the runtime's
    /// clock, is on the edges' clock: the edges' clock is read first, so
    /// the time worked out is never later than it should be. A bound that
    /// has already passed on the runtime's clock leaves `word` alone.
    fn publish(&self, fresh: Nanos, clock: &SystemClock) {
        let until = match fresh {
            0 => return,
            u64::MAX => u64::MAX,
            fresh => {
                let edges = clock.now();
                let runtime = self.system.now();
                let Some(left) = fresh.checked_sub(runtime).filter(|&left| left > 0) else {
                    return;
                };
                edges.saturating_add(left)
            }
        };
        self.word.fetch_max(until, Ordering::Release);
    }

    /// Whether every key in `keys` was retired through the feed.
    pub(crate) fn unretired(&self, keys: Vec<u32>) -> Vec<u32> {
        let fed = lock(&self.fed);
        keys.into_iter()
            .filter(|key| !fed.retired.contains(key))
            .collect()
    }

    /// Writes a system record of `kind` with `entries`, and waits for the
    /// feed thread to have handed it to every edge of this node: returns
    /// what became of it there.
    ///
    /// # Errors
    ///
    /// The log's refusal of the record, unchanged: the caller says what it
    /// means for its call. [`ChangeError::NotEverywhere`], in `Ok(Err)`,
    /// if this node had not handed it to its edges within the wait.
    pub(crate) fn write(
        &self,
        kind: u8,
        entries: Vec<(Vec<u8>, Timestamp)>,
        shared: &Shared,
    ) -> Result<Result<Applied, ChangeError>, Refusal> {
        let lsn = self.system.write(kind, entries, CHANGE_WAIT)?;
        Ok(self.handed(lsn, shared))
    }

    /// Waits up to [`CHANGE_WAIT`] for the feed thread to have handed every
    /// edge the record at `lsn`, and returns what became of it.
    fn handed(&self, lsn: Lsn, shared: &Shared) -> Result<Applied, ChangeError> {
        let deadline = Instant::now() + CHANGE_WAIT;
        let mut fed = lock(&self.fed);
        while fed.through < lsn {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || shared.stop.load(Ordering::Acquire) {
                return Err(ChangeError::NotEverywhere {
                    applied: Applied::default(),
                    waiting: shared.running(),
                });
            }
            fed = self
                .moved
                .wait_timeout(fed, left.min(FEED_WAIT))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        // Its own outcome, or that of the set that covered it.
        fed.outcomes
            .iter()
            .find(|(at, _)| *at >= lsn)
            .map_or_else(|| Ok(Applied::default()), |(_, outcome)| outcome.clone())
    }
}

/// The feed thread: hands what partition 0's copy applies to every edge,
/// in order, and moves the time the edges read once every edge has taken
/// everything handed out before it. Ends when the server stops, and gives
/// the feed back.
pub(crate) fn feed(
    mut feed: SystemFeed,
    revokes: Arc<Revokes>,
    mut published: Nanos,
    shared: Arc<Shared>,
    wakers: Arc<[Arc<Waker>]>,
) {
    // Whether the last change handed out had yet to reach some edge.
    let mut lagging = false;
    while !shared.stop.load(Ordering::Acquire) {
        let (fresh, events) = feed.next(FEED_WAIT);
        let handed = !events.is_empty();
        for event in events {
            let (at, entries, set) = match event {
                SystemEvent::Set { through, entries } => (through, entries, true),
                SystemEvent::Applied(applied) => {
                    let kind = applied.kind;
                    let entries = applied
                        .entries
                        .into_iter()
                        .map(|(key, end)| (kind, key, end))
                        .collect();
                    (applied.lsn, entries, false)
                }
                _ => continue,
            };
            let mut changes = Vec::new();
            let mut noted = Vec::new();
            for (kind, key, end) in entries {
                if let Some(change) = change_of(kind, &key, end) {
                    changes.push(change);
                    noted.push((kind, key, end));
                }
            }
            if set {
                // A set in the middle of the feed follows records that were
                // never handed out: an unrevoke among them shows only as an
                // id this server handed out that the set lacks.
                let fed = lock(&revokes.fed);
                let kept: BTreeSet<&[u8]> = noted
                    .iter()
                    .filter(|(kind, _, end)| *kind == KIND_REVOKE && *end != Timestamp(0))
                    .map(|(_, key, _)| &key[..])
                    .collect();
                let gone: Vec<[u8; 16]> = fed
                    .held
                    .keys()
                    .filter(|id| !kept.contains(&id[..]))
                    .copied()
                    .collect();
                drop(fed);
                for id in gone {
                    changes.push(Arc::new(Unrevoke::new(id)));
                    noted.push((KIND_REVOKE, id.to_vec(), Timestamp(0)));
                }
            }
            let outcome = if changes.is_empty() {
                Ok(Applied::default())
            } else {
                let delivered = shared.deliver(&wakers, &changes);
                lagging = delivered.last().is_some_and(|d| !d.everywhere());
                outcome_of(&delivered)
            };
            let mut fed = lock(&revokes.fed);
            for (kind, key, end) in &noted {
                fed.note(*kind, key, *end);
            }
            fed.outcome(at, outcome);
            drop(fed);
            revokes.moved.notify_all();
        }
        if lagging && !handed {
            // An edge had yet to take the last change: a change that does
            // nothing tells when every edge has taken all before it.
            let marker: Arc<dyn Any + Send + Sync> =
                Arc::new(Freshness::new(revokes.word.clone(), 0, UNFRESH_RETRY_MS));
            let delivered = shared.deliver(&wakers, &[marker]);
            lagging = delivered.last().is_some_and(|d| !d.everywhere());
        }
        if !lagging && fresh > published {
            revokes.publish(fresh, &shared.clock);
            published = fresh;
        }
    }
}

/// What became of the changes made of one record: the first that did not
/// reach every edge, or what the last did.
fn outcome_of(delivered: &[Delivery]) -> Result<Applied, ChangeError> {
    let mut last = Ok(Applied::default());
    for delivery in delivered {
        last = delivery.result();
        if last.is_err() {
            break;
        }
    }
    last
}

/// The [`Freshness`] every token check of a server is given: it reads
/// `word`, on the edges' own clock.
pub(crate) fn freshness(word: Arc<AtomicU64>) -> Freshness {
    Freshness::new(word, 0, UNFRESH_RETRY_MS)
}

/// How long [`on_primary`] goes on by default: long enough for a group to
/// choose a new primary of partition 0 after one is lost.
pub const PRIMARY_WAIT: Duration = Duration::from_secs(10);

/// The first wait between two nodes that gave no primary, and the longest.
const FIRST_STEP: Duration = Duration::from_millis(10);
const LAST_STEP: Duration = Duration::from_secs(1);

/// Makes a change kept in the log, such as a revoke, on the primary of
/// partition 0 of a group of `nodes` nodes: calls `call` with node
/// `first`, and while the node turns the change down as one that is not
/// the primary, or for a while cannot take it, with another, until one
/// takes it or `wait` ([`PRIMARY_WAIT`] is a fair one) has passed.
///
/// A node that names the primary is followed to it at once. One that names
/// none, or that is stopping, gives way to the next node, after a wait
/// that starts at 10 ms and doubles up to 1 second, each one taken at a
/// random point between half the step and the whole, so that many callers
/// after a failover do not move in step. Any other error ends it at once:
/// `call` is not tried again for it.
///
/// Revokes, unrevokes and retired keys may be made again: a node that said
/// the outcome is not known has or has not written it, and writing it
/// again leaves the same in force.
///
/// # Errors
///
/// The node and the error it gave last: the first error that is not one
/// of those, or the last one when `wait` has passed.
pub fn on_primary<T>(
    nodes: u16,
    first: u16,
    wait: Duration,
    call: impl FnMut(u16) -> Result<T, ChangeError>,
) -> Result<(u16, T), (u16, ChangeError)> {
    on_primary_with_sleep(nodes, first, wait, call, std::thread::sleep)
}

fn on_primary_with_sleep<T>(
    nodes: u16,
    first: u16,
    wait: Duration,
    mut call: impl FnMut(u16) -> Result<T, ChangeError>,
    mut sleep: impl FnMut(Duration),
) -> Result<(u16, T), (u16, ChangeError)> {
    let nodes = nodes.max(1);
    let deadline = Instant::now().checked_add(wait);
    let mut at = first % nodes;
    let mut step = FIRST_STEP;
    // Whether the node asked was named by the one before: two in a row
    // that name another wait, as a group choosing its primary can.
    let mut named = false;
    loop {
        let error = match call(at) {
            Ok(done) => return Ok((at, done)),
            Err(error) => error,
        };
        let refusal = match &error {
            ChangeError::NotWritten { refusal, .. } => refusal,
            _ => return Err((at, error)),
        };
        let (next, rest) = match refusal.code {
            RefusalCode::NotLeader => match refusal.leader {
                Some(leader) if leader != at && leader < nodes && !named => (leader, false),
                Some(leader) if leader != at && leader < nodes => (leader, true),
                _ => ((at + 1) % nodes, true),
            },
            RefusalCode::Stopped
            | RefusalCode::ShuttingDown
            | RefusalCode::Overloaded
            | RefusalCode::Unavailable => ((at + 1) % nodes, true),
            _ => return Err((at, error)),
        };
        let now = Instant::now();
        if deadline.is_some_and(|deadline| now >= deadline) {
            return Err((at, error));
        }
        if rest {
            let pause = jitter(step);
            let pause = deadline.map_or(pause, |d| pause.min(d.saturating_duration_since(now)));
            sleep(pause);
            step = (step * 2).min(LAST_STEP);
        }
        named = !rest;
        at = next;
    }
}

/// A wait at a random point between half of `step` and the whole of it.
fn jitter(step: Duration) -> Duration {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u128(Instant::now().elapsed().as_nanos());
    let half = step / 2;
    let span = u64::try_from(half.as_nanos()).unwrap_or(u64::MAX).max(1);
    half + Duration::from_nanos(hasher.finish() % span)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn not_leader(leader: Option<u16>) -> ChangeError {
        ChangeError::NotWritten {
            refusal: Refusal::not_leader(leader, "not the primary"),
            keys: Vec::new(),
        }
    }

    #[test]
    fn a_change_follows_the_named_primary_at_once() {
        let mut asked = Vec::new();
        let mut sleeps = Vec::new();
        let done = on_primary_with_sleep(
            3,
            0,
            PRIMARY_WAIT,
            |node| {
                asked.push(node);
                if node == 2 {
                    Ok("taken")
                } else {
                    Err(not_leader(Some(2)))
                }
            },
            |pause| sleeps.push(pause),
        );
        assert_eq!(done, Ok((2, "taken")));
        assert_eq!(asked, vec![0, 2]);
        assert!(sleeps.is_empty(), "expected no sleep, got {sleeps:?}");
    }

    #[test]
    fn with_no_primary_named_each_other_node_is_asked_in_turn_after_a_growing_wait() {
        let mut asked = Vec::new();
        let mut sleeps = Vec::new();
        let done = on_primary_with_sleep(
            3,
            1,
            PRIMARY_WAIT,
            |node| {
                asked.push(node);
                if asked.len() == 5 {
                    Ok(())
                } else {
                    Err(not_leader(None))
                }
            },
            |pause| sleeps.push(pause),
        );
        assert_eq!(done, Ok((2, ())));
        assert_eq!(asked, vec![1, 2, 0, 1, 2]);
        assert_eq!(sleeps.len(), 4, "{sleeps:?}");
        // Each wait is between half its step and the whole: 10, 20, 40 and 80 ms.
        for (wait, step) in sleeps.iter().zip([10u64, 20, 40, 80]) {
            assert!(
                *wait >= Duration::from_millis(step / 2) && *wait <= Duration::from_millis(step),
                "{sleeps:?}"
            );
        }
    }

    #[test]
    fn an_error_that_is_not_about_the_primary_ends_it_at_once() {
        let mut asked = 0;
        let done: Result<(u16, ()), _> = on_primary(3, 0, PRIMARY_WAIT, |_| {
            asked += 1;
            Err(ChangeError::NotWritten {
                refusal: Refusal::new(RefusalCode::TooLarge, "full"),
                keys: Vec::new(),
            })
        });
        assert!(
            matches!(done, Err((0, ChangeError::NotWritten { .. }))),
            "{done:?}"
        );
        assert_eq!(asked, 1);
        let mut asked = 0;
        let done: Result<(u16, ()), _> = on_primary(3, 1, PRIMARY_WAIT, |_| {
            asked += 1;
            Err(ChangeError::NoEdge)
        });
        assert_eq!(done, Err((1, ChangeError::NoEdge)));
        assert_eq!(asked, 1);
    }

    #[test]
    fn at_the_deadline_the_last_refusal_comes_back_with_its_node() {
        let began = Instant::now();
        let done: Result<(u16, ()), _> = on_primary(2, 0, Duration::from_millis(100), |node| {
            Err(ChangeError::NotWritten {
                refusal: Refusal::new(RefusalCode::ShuttingDown, format!("node {node} stops")),
                keys: Vec::new(),
            })
        });
        let (node, error) = done.unwrap_err();
        let ChangeError::NotWritten { refusal, .. } = error else {
            panic!("{error:?}");
        };
        assert_eq!(refusal.detail, format!("node {node} stops"));
        assert!(began.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn two_nodes_that_name_each_other_are_asked_after_a_wait() {
        let mut times = Vec::new();
        let done: Result<(u16, ()), _> = on_primary(2, 0, Duration::from_millis(200), |node| {
            times.push(Instant::now());
            Err(not_leader(Some(1 - node)))
        });
        assert!(done.is_err());
        // Not a busy loop: the hops after the first wait.
        assert!(times.len() < 20, "{} calls", times.len());
    }

    #[test]
    fn a_jittered_wait_is_between_half_its_step_and_the_whole() {
        for _ in 0..1_000 {
            let wait = jitter(Duration::from_millis(10));
            assert!(wait >= Duration::from_millis(5) && wait < Duration::from_millis(10));
        }
    }

    #[test]
    fn the_entries_the_server_writes_are_handed_out_as_the_checks_take_them() {
        let id = [7; 16];
        let hold = change_of(KIND_REVOKE, &id, Timestamp(9)).unwrap();
        assert_eq!(
            hold.downcast_ref::<Hold>(),
            Some(&Hold::new(id, Timestamp(9)))
        );
        let unrevoke = change_of(KIND_REVOKE, &id, Timestamp(0)).unwrap();
        assert_eq!(
            unrevoke.downcast_ref::<Unrevoke>(),
            Some(&Unrevoke::new(id))
        );
        let retire = change_of(KIND_RETIRE, &3u32.to_le_bytes(), Timestamp(u64::MAX)).unwrap();
        assert_eq!(retire.downcast_ref::<RetireKey>(), Some(&RetireKey::new(3)));
        // Another kind, or a key of another length, is not the server's.
        assert!(change_of(3, &id, Timestamp(9)).is_none());
        assert!(change_of(KIND_REVOKE, &[7; 15], Timestamp(9)).is_none());
        assert!(change_of(KIND_RETIRE, &id, Timestamp(9)).is_none());
    }
}
