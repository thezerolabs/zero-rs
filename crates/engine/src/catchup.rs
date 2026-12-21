//! Subscriptions that start from a position in the log.
//!
//! A subscribe from a position the partition has already passed catches up.
//! When it comes in, the engine settles where its history ends, the last
//! position given out, and from then on parks every item published for the
//! key for it, in the order the items are decided. Once its `Subscribed`
//! has come out, the history is handed out for a [`CatchUpFollower`] to
//! read on another thread, never on the partition's, and to hand to the
//! subscriber. When the follower has done so it says so, and the engine
//! either joins the subscription onto the live items, the parked ones first,
//! or, if more were parked than may be joined at once, hands those out to
//! the follower as well, a few times at most (D271, D272).
//!
//! The follower hands over every item of one part before it says it is
//! done, and the engine releases the items after a part only once it has
//! heard so, so the subscriber gets everything in order: no gap, nothing
//! twice. Each part also starts only after what came before it has come
//! out, the `Subscribed` included (D270).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use zr_core::{
    App, CodecCtx, CodecError, DecodeOutcome, Fact, LogError, LogReader, Lsn, Mark, PartitionId,
    PartitionRule, Place, PlacementKeyError, Position, Publish, PublishBuf, Refusal,
};

/// Returns whether `topic` shares the byte-for-byte placement key of `key`
/// under `rule`.
///
/// Under [`PartitionRule::WholeKey`], this requires exact equality
/// `topic == key`. Under [`PartitionRule::Prefix`], both `key` and `topic`
/// must produce valid placement keys (`1..=255` bytes) that are identical byte
/// for byte.
#[inline]
pub(crate) fn same_placement_key(
    rule: PartitionRule,
    key_pk: Result<&[u8], PlacementKeyError>,
    key: &[u8],
    topic: &[u8],
) -> bool {
    match rule {
        PartitionRule::WholeKey => topic == key,
        _ => {
            matches!((key_pk, rule.placement_key(topic)), (Ok(a), Ok(b)) if a == b)
        }
    }
}

/// High bit set on [`CatchUp::id`] for floor-hash check parts so
/// [`Engine::caught_up`](crate::Engine::caught_up) tells them apart from
/// catch-up parts with one bit test.
pub(crate) const CHECK_BIT: u64 = 1 << 63;

use crate::error::EngineError;
use crate::follow::read_records;

/// The most records a follower reads for catch-ups at a time.
pub const CATCH_UP_BATCH: usize = 256;

/// The most parked items that are joined straight onto a subscription's
/// live items once it has caught up. More are handed to the follower first.
pub const SPLICE_MAX: usize = 64;

/// The most times the items parked for a subscription are handed to the
/// follower after its history. A subscription that still has more than
/// [`SPLICE_MAX`] parked after that is told it lagged.
pub const MAX_PASSES: u32 = 3;

/// A part of the catch-up of one subscription, for a [`CatchUpFollower`] to
/// deliver: first the records of its history, later what was published for
/// its key while those were delivered. Handed out by
/// [`Engine::take_catch_up`](crate::Engine::take_catch_up).
pub struct CatchUp<T> {
    pub(crate) id: u64,
    pub(crate) token: T,
    pub(crate) key: Bytes,
    pub(crate) partition: PartitionId,
    pub(crate) stop: Arc<AtomicBool>,
    pub(crate) part: Part,
}

impl<T> CatchUp<T> {
    /// The number the engine knows the catch-up by.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The subscriber.
    ///
    /// For a check of the log, that of the resume that asked first. Nothing is
    /// delivered to it.
    pub fn token(&self) -> &T {
        &self.token
    }

    /// The key subscribed to.
    ///
    /// For a check of the log, that of the resume that asked first. Nothing is
    /// delivered to it.
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// Whether this part is a floor chain-hash check rather than a catch-up
    /// read or parked-item delivery.
    pub fn is_check(&self) -> bool {
        self.id & CHECK_BIT != 0
    }
}

/// What one part holds.
pub(crate) enum Part {
    /// The records after `after`, up to `mark`, read from the log. When `skip`
    /// is `Some(fact)`, items at `after.next()` whose fact is `<= fact` are
    /// skipped.
    Log {
        after: Lsn,
        mark: Lsn,
        skip: Option<Fact>,
    },
    /// Items published for the key, everything up to `mark` that came
    /// after the parts before.
    Items { mark: Lsn, items: Vec<Parked> },
    /// Checks that the batch holding `floor` carries chain hash `hash`.
    /// Runs to its result without reading any stop flag.
    Check { floor: Lsn, hash: u64 },
}

/// How a part of a catch-up ended on the follower's side.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CaughtUp {
    /// Every item of the part was handed to the subscriber, or a check of the
    /// log matched (or held unchecked because the floor was released or had no
    /// chain).
    Done,
    /// The log no longer holds a record the part needed (D48), or could not
    /// read it. For a check of the log, the position could not be read.
    Released,
    /// A check of the log found another chain hash at the position. The log is
    /// not the one the resume's run began on.
    Differs,
    /// The log holds a record the part needed and cannot give it: it cannot
    /// read it back, as at a batch that fails its checksum, or it read it
    /// back whole and the record cannot be decoded. Either is there for good
    /// at this position. The subscriber is told so, as it is not told that
    /// its history was released, which would have it resume into the same
    /// record again.
    Damaged(Lsn),
    /// The follower stopped before the end: the engine asked it to, or the
    /// subscriber had gone.
    Stopped,
}

/// What became of an item a [`CatchUpFollower`] offered a subscriber.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// The subscriber has it.
    Taken,
    /// The subscriber has no room now. The item is offered again later.
    Full,
    /// The subscriber has gone. Nothing more is offered to it.
    Gone,
}

/// An item published for a key while a subscription to it catches up.
pub(crate) struct Parked {
    /// The position that must be durable before it may go out.
    pub(crate) gate: Lsn,
    pub(crate) place: Place,
    pub(crate) body: Bytes,
}

/// What one parked item is charged, besides its body, against the bound on
/// parked bytes: so that the bound holds the number of items down too,
/// empty ones included.
const PARKED_COST: usize = std::mem::size_of::<Parked>();

/// Application-requested end awaiting drain of every item up to and including
/// `lsn`.
pub(crate) struct EndAt {
    /// Inclusive last record whose items belong to this subscription.
    pub(crate) lsn: Lsn,
    /// Durability gate for the trailing `Outcome::Ended` notice.
    pub(crate) gate: Lsn,
    /// Refusal delivered in `Outcome::Ended`.
    pub(crate) refusal: Refusal,
}

/// One subscription catching up, on the engine's side.
pub(crate) struct Job<T> {
    pub(crate) token: T,
    pub(crate) key: Bytes,
    /// Authenticated caller supplied via `subscribe_as`, or `None` for
    /// anonymous subscriptions.
    pub(crate) caller: Option<Bytes>,
    /// The position the log read starts after (`asked - 1` when `skip` is set,
    /// otherwise `asked`).
    pub(crate) after: Lsn,
    /// When resuming inside a record, facts at `after.next()` up to and
    /// including this fact are skipped.
    pub(crate) skip: Option<Fact>,
    /// The last record of its history.
    pub(crate) mark: Lsn,
    /// The gate of its `Subscribed`.
    pub(crate) gate: Lsn,
    /// Tells the follower to stop.
    pub(crate) stop: Arc<AtomicBool>,
    /// Its `Subscribed` has come out.
    pub(crate) started: bool,
    /// The follower has a part of it and is to report on it.
    pub(crate) running: bool,
    /// How many parts have been handed out.
    pub(crate) parts: u32,
    /// The mark of the last part handed out.
    pub(crate) part_mark: Lsn,
    /// Nothing published for the key after this has been handed to the
    /// subscriber.
    pub(crate) sent: Lsn,
    /// What was published for the key and has not been handed out.
    pub(crate) parked: VecDeque<Parked>,
    /// What `parked` is charged against the bound on parked bytes.
    pub(crate) bytes: usize,
    /// More was published than could be parked for it: it ends with
    /// `Lagged`.
    pub(crate) lagged: bool,
    /// Its subscriber has gone: it ends without a word.
    pub(crate) dropped: bool,
    /// Unsubscribes that came while the follower had a part of it. Each is
    /// answered once the follower has reported, after the last item it
    /// handed out.
    pub(crate) unsubscribes: u32,
    /// While waiting on a follower floor check, the resume's unqueued asked
    /// mark (including its asked run). `None` once `Subscribed` has entered a
    /// held queue.
    pub(crate) check: Option<Box<Mark>>,
    /// When set, the application ended this subscription at `EndAt::lsn`; all
    /// items through that record drain out before `Outcome::Ended` is emitted,
    /// and nothing decided after is parked.
    pub(crate) end_refusal: Option<EndAt>,
}

impl<T> Job<T> {
    pub(crate) fn new(
        token: T,
        key: Bytes,
        caller: Option<Bytes>,
        asked: Lsn,
        skip: Option<Fact>,
        mark: Lsn,
        gate: Lsn,
    ) -> Job<T> {
        let after = if skip.is_some() {
            debug_assert!(asked.0 > 0);
            Lsn(asked.0 - 1)
        } else {
            asked
        };
        Job {
            token,
            key,
            caller,
            after,
            skip,
            mark,
            gate,
            stop: Arc::new(AtomicBool::new(false)),
            started: false,
            running: false,
            parts: 0,
            part_mark: after,
            sent: asked,
            parked: VecDeque::new(),
            bytes: 0,
            lagged: false,
            dropped: false,
            unsubscribes: 0,
            check: None,
            end_refusal: None,
        }
    }

    /// Whether it is aborting immediately without draining further parts.
    pub(crate) fn is_aborting(&self) -> bool {
        self.lagged || self.dropped || self.unsubscribes > 0
    }

    /// Whether nothing more should be parked for this catch-up (either
    /// aborting or sealed at an application-requested end).
    pub(crate) fn is_ending(&self) -> bool {
        self.is_aborting() || self.end_refusal.is_some()
    }

    /// Asks the follower to stop as soon as it can.
    pub(crate) fn halt(&self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// The subscriptions catching up, by the number that names each.
pub(crate) struct Jobs<T> {
    by_id: BTreeMap<u64, Job<T>>,
    by_key: HashMap<Vec<u8>, Vec<u64>>,
    next_id: u64,
    /// What all parked items are charged together.
    bytes: usize,
}

impl<T: PartialEq> Jobs<T> {
    pub(crate) fn new() -> Jobs<T> {
        Jobs {
            by_id: BTreeMap::new(),
            by_key: HashMap::new(),
            next_id: 1,
            bytes: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Whether a subscription to `key` is catching up.
    pub(crate) fn has_key(&self, key: &[u8]) -> bool {
        !self.by_id.is_empty() && self.by_key.contains_key(key)
    }

    /// How many subscriptions to `key` are catching up.
    pub(crate) fn key_len(&self, key: &[u8]) -> usize {
        if self.by_id.is_empty() {
            return 0;
        }
        self.by_key.get(key).map_or(0, Vec::len)
    }

    /// Adds a job and returns the number that names it.
    pub(crate) fn add(&mut self, job: Job<T>) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.by_key.entry(job.key.to_vec()).or_default().push(id);
        self.by_id.insert(id, job);
        id
    }

    pub(crate) fn get_mut(&mut self, id: u64) -> Option<&mut Job<T>> {
        self.by_id.get_mut(&id)
    }

    /// The job `token` has for `key`, if it has one.
    pub(crate) fn find(&self, token: &T, key: &[u8]) -> Option<u64> {
        self.by_key
            .get(key)?
            .iter()
            .copied()
            .find(|id| self.by_id.get(id).is_some_and(|job| job.token == *token))
    }

    /// Every job's number, in the order they were made.
    pub(crate) fn ids(&self) -> Vec<u64> {
        self.by_id.keys().copied().collect()
    }

    /// Job numbers whose subscribed key maps to `placement_key` under `rule`,
    /// in ascending creation order.
    pub(crate) fn matching_ids(&self, rule: PartitionRule, placement_key: &[u8]) -> Vec<u64> {
        if self.by_id.is_empty() {
            return Vec::new();
        }
        if rule == PartitionRule::WholeKey {
            return self.by_key.get(placement_key).cloned().unwrap_or_default();
        }
        self.by_id
            .iter()
            .filter_map(|(&id, job)| {
                (rule.placement_key(&job.key).ok() == Some(placement_key)).then_some(id)
            })
            .collect()
    }

    pub(crate) fn remove(&mut self, id: u64) -> Option<Job<T>> {
        let job = self.by_id.remove(&id)?;
        self.bytes -= job.bytes;
        if let Some(ids) = self.by_key.get_mut(&job.key[..]) {
            ids.retain(|&other| other != id);
            if ids.is_empty() {
                self.by_key.remove(&job.key[..]);
            }
        }
        Some(job)
    }

    /// Takes what is parked for a job, to hand out.
    pub(crate) fn unpark(&mut self, id: u64) -> VecDeque<Parked> {
        match self.by_id.get_mut(&id) {
            Some(job) => {
                self.bytes -= job.bytes;
                job.bytes = 0;
                std::mem::take(&mut job.parked)
            }
            None => VecDeque::new(),
        }
    }

    /// Parks an item for every job on `key` that is not ending. A job that
    /// cannot take it, because it holds `max_items` already or all jobs
    /// together would be charged more than `max_bytes`, lets go of what it
    /// holds and is marked as lagged; its number is pushed onto `over`.
    #[allow(
        clippy::too_many_arguments,
        reason = "called from one place, with the bounds it is given"
    )]
    pub(crate) fn park(
        &mut self,
        key: &[u8],
        gate: Lsn,
        place: Place,
        body: &Bytes,
        max_items: usize,
        max_bytes: usize,
        over: &mut Vec<u64>,
    ) {
        let Some(ids) = self.by_key.get(key) else {
            return;
        };
        let cost = body.len() + PARKED_COST;
        for id in ids {
            let Some(job) = self.by_id.get_mut(id) else {
                continue;
            };
            if job.is_ending() {
                continue;
            }
            if job.parked.len() >= max_items || self.bytes + cost > max_bytes {
                self.bytes -= job.bytes;
                job.bytes = 0;
                job.parked = VecDeque::new();
                job.lagged = true;
                over.push(*id);
                continue;
            }
            self.bytes += cost;
            job.bytes += cost;
            job.parked.push_back(Parked {
                gate,
                place,
                body: body.clone(),
            });
        }
    }
}

/// An item a follower has for a subscriber.
struct Item {
    /// The position that must be durable before it may go out.
    gate: Lsn,
    lsn: Lsn,
    fact: Fact,
    body: Bytes,
}

/// A part a follower is working on.
struct Running<T> {
    id: u64,
    token: T,
    key: Bytes,
    partition: PartitionId,
    stop: Arc<AtomicBool>,
    /// The next record to read. Past `mark` once there is nothing more to
    /// read.
    next: Lsn,
    mark: Lsn,
    /// When set, items at `lsn` with `fact <= upto` are skipped.
    skip: Option<(Lsn, Fact)>,
    /// Read or handed over, and not yet taken by the subscriber.
    pending: VecDeque<Item>,
    /// The position of the last item the subscriber took.
    sent: Lsn,
}

impl<T> Running<T> {
    /// Whether it needs the next records and can take them.
    fn wants_more(&self) -> bool {
        self.pending.is_empty() && self.next <= self.mark
    }

    /// Whether an item at `(lsn, fact)` falls at or before the asked mark.
    fn skips(&self, lsn: Lsn, fact: Fact) -> bool {
        self.skip
            .is_some_and(|(at, upto)| lsn == at && fact <= upto)
    }

    /// The position after which nothing published for the key has been
    /// handed to the subscriber.
    fn through(&self) -> Lsn {
        if self.pending.is_empty() {
            self.sent.max(Lsn(self.next.0 - 1))
        } else {
            self.sent
        }
    }
}

/// A log reader shared by the catch-ups of one partition.
struct Reader {
    reader: Box<dyn LogReader>,
    /// The record it reads next without looking for it: one past the last
    /// it read.
    at: Lsn,
    /// When it was last used, by the follower's count.
    used: u64,
}

/// A queued floor chain-hash check. Holds no stop flag: it runs to its result
/// whatever becomes of the resumes waiting on it.
struct CheckJob {
    id: u64,
    floor: Lsn,
    hash: u64,
}

/// Delivers the catch-ups of one partition: reads their history from the
/// log, a batch of at most [`CATCH_UP_BATCH`] records at a time, and hands
/// the items to the subscribers.
///
/// It also checks the log for resumes that wait on it, one check per
/// [`CatchUpFollower::step`]. A check serves no one subscriber, so nothing
/// stops it: it runs to its end and is always reported.
///
/// It runs on a follower thread. The catch-ups that need records near each
/// other share one read, and each turn goes to the next catch-up in line, so
/// that a long history does not hold up a short one. A subscriber that has
/// no room holds up only its own catch-up.
pub struct CatchUpFollower<T> {
    readers: Vec<Reader>,
    jobs: Vec<Running<T>>,
    checks: VecDeque<CheckJob>,
    /// Where the next turn starts looking.
    turn: usize,
    used: u64,
    done: VecDeque<(u64, Lsn, CaughtUp)>,
    /// Bounded FIFO cache of observed immutable floor chain hashes so distinct
    /// bogus hashes at the same floor do not re-scan a full WAL segment.
    floor_hashes: BTreeMap<Lsn, Option<u64>>,
    floor_order: VecDeque<Lsn>,
    /// The position and the error of the last read that ended parts as
    /// damaged, until the driver takes them for health.
    damage: Option<(Lsn, String)>,
    /// Partition rule governing placement-key selection and topic checks.
    rule: PartitionRule,
    /// Cumulative emitted topics rejected during catch-up for mismatched or
    /// invalid placement keys.
    publish_topic_mismatches: u64,
    /// Unreported topic mismatches accumulated since the last
    /// [`CatchUpFollower::take_publish_topic_mismatches`] call.
    pending_mismatches: u64,
    publish_buf: PublishBuf,
    items: Vec<(Bytes, Fact, Bytes)>,
}

impl<T> CatchUpFollower<T> {
    /// A follower that reads with `readers`, all onto the partition's log.
    /// Catch-ups far apart in the log each keep a reader of their own, up to
    /// as many as there are; with none, every catch-up that needs the log
    /// fails as released.
    ///
    /// Uses [`PartitionRule::WholeKey`] by default; call
    /// [`CatchUpFollower::with_partition_rule`] when the partition uses a
    /// prefix rule.
    pub fn new(readers: Vec<Box<dyn LogReader>>) -> CatchUpFollower<T> {
        CatchUpFollower {
            readers: readers
                .into_iter()
                .map(|reader| Reader {
                    reader,
                    at: Lsn::ZERO,
                    used: 0,
                })
                .collect(),
            jobs: Vec::new(),
            checks: VecDeque::new(),
            turn: 0,
            used: 0,
            done: VecDeque::new(),
            floor_hashes: BTreeMap::new(),
            floor_order: VecDeque::new(),
            damage: None,
            rule: PartitionRule::WholeKey,
            publish_topic_mismatches: 0,
            pending_mismatches: 0,
            publish_buf: PublishBuf::new(),
            items: Vec::new(),
        }
    }

    /// Sets the partition's [`PartitionRule`] used to match log records by
    /// placement key and reject emitted topics from other placement keys.
    pub fn with_partition_rule(mut self, rule: PartitionRule) -> CatchUpFollower<T> {
        self.rule = rule;
        self
    }

    /// The [`PartitionRule`] used by this follower.
    pub fn partition_rule(&self) -> PartitionRule {
        self.rule
    }

    /// Total emitted topics dropped by this follower because their placement
    /// key did not match the record's placement key byte for byte.
    pub fn publish_topic_mismatches(&self) -> u64 {
        self.publish_topic_mismatches
    }

    /// Returns and clears the count of emitted topic placement-key mismatches
    /// observed since the previous call, leaving
    /// [`CatchUpFollower::publish_topic_mismatches`] unchanged.
    pub fn take_publish_topic_mismatches(&mut self) -> u64 {
        std::mem::take(&mut self.pending_mismatches)
    }

    /// Takes on a part of a catch-up or a floor check.
    pub fn add(&mut self, catch_up: CatchUp<T>) {
        let CatchUp {
            id,
            token,
            key,
            partition,
            stop,
            part,
        } = catch_up;
        let (next, mark, skip, pending) = match part {
            Part::Check { floor, hash } => {
                self.checks.push_back(CheckJob { id, floor, hash });
                return;
            }
            Part::Log { after, mark, skip } => {
                let first = Lsn(after.0.saturating_add(1));
                (first, mark, skip.map(|fact| (first, fact)), VecDeque::new())
            }
            Part::Items { mark, items } => {
                let pending = items
                    .into_iter()
                    .map(|parked| Item {
                        gate: parked.gate,
                        lsn: parked.place.lsn(),
                        fact: parked.place.fact(),
                        body: parked.body,
                    })
                    .collect();
                (Lsn(mark.0.saturating_add(1)), mark, None, pending)
            }
        };
        self.jobs.push(Running {
            id,
            token,
            key,
            partition,
            stop,
            next,
            mark,
            skip,
            pending,
            sent: Lsn::ZERO,
        });
    }

    /// How many parts and checks it is working on.
    pub fn len(&self) -> usize {
        self.jobs.len() + self.checks.len()
    }

    /// Whether it has nothing to do.
    pub fn is_empty(&self) -> bool {
        self.jobs.is_empty() && self.checks.is_empty()
    }

    /// The next part that has ended, to report to the engine with
    /// [`Engine::caught_up`](crate::Engine::caught_up): its number, the
    /// position after which nothing published for the key was handed to the
    /// subscriber, and how it ended.
    pub fn take_done(&mut self) -> Option<(u64, Lsn, CaughtUp)> {
        self.done.pop_front()
    }

    /// The position and the error of the log that the last read to end
    /// parts as [`CaughtUp::Damaged`] met, if one has since this was last
    /// called: for the driver to show in health, as it shows the error a
    /// sink or a view stops at.
    pub fn take_damage(&mut self) -> Option<(Lsn, String)> {
        self.damage.take()
    }

    /// The position of the first record the log still holds, if its readers
    /// can tell: for the driver to learn when the log has let go of the
    /// damage it showed.
    pub fn first(&self) -> Option<Lsn> {
        self.readers.first().and_then(|r| r.reader.first())
    }

    /// Gives up every part it is working on, for the driver to call after a
    /// panic in [`CatchUpFollower::step`]: of the application, which
    /// publishes the facts it reads, or of what delivers the items. What the
    /// follower then holds for its parts cannot be trusted: a part may hold
    /// the items of half a batch, and reading on would hand them out twice.
    ///
    /// Each part ends as [`CaughtUp::Released`] does, at the position after
    /// which its subscriber was handed nothing, so the engine tells the
    /// subscriber that it lagged and where to resume, and answers every
    /// unsubscribe that waits on the part. Nothing more is handed out for
    /// any of them. The follower itself stays usable for the parts it is
    /// given later (DX11212).
    pub fn abandon(&mut self) {
        for job in self.jobs.drain(..) {
            // A part that holds items the subscriber has not taken ends at
            // the last one it took. An item whose delivery panicked counts
            // as not taken: a subscriber that resumes may see it twice, and
            // never misses it. For the same reason a record of which the
            // subscriber took some items and not the rest ends the part
            // before that record.
            let through = match job.pending.front() {
                Some(item) if item.lsn <= job.sent => Lsn(item.lsn.0 - 1),
                _ => job.through(),
            };
            self.done.push_back((job.id, through, CaughtUp::Released));
        }
        for check in self.checks.drain(..) {
            self.done
                .push_back((check.id, check.floor, CaughtUp::Released));
        }
        for reader in &mut self.readers {
            // Where each stopped is not known.
            reader.at = Lsn::ZERO;
        }
        self.turn = 0;
        self.publish_buf.clear();
        self.items.clear();
    }

    /// Runs at most one queued floor chain-hash check to its result, without
    /// reading any stop flag.
    fn run_check(&mut self) -> bool {
        let Some(check) = self.checks.pop_front() else {
            return false;
        };
        if let Some(&cached) = self.floor_hashes.get(&check.floor) {
            let how = match cached {
                Some(found) if found == check.hash => CaughtUp::Done,
                Some(_) => CaughtUp::Differs,
                None => CaughtUp::Done,
            };
            self.done.push_back((check.id, check.floor, how));
            return true;
        }
        let pick = self
            .readers
            .iter()
            .enumerate()
            .min_by_key(|(_, reader)| reader.used)
            .map(|(at, _)| at);
        let Some(r) = pick else {
            self.done
                .push_back((check.id, check.floor, CaughtUp::Released));
            return true;
        };
        self.used += 1;
        let reader = &mut self.readers[r];
        reader.used = self.used;
        let how = match reader.reader.chain_hash_at(check.floor) {
            Ok(observed) => {
                const MAX_FLOOR_HASHES: usize = 256;
                if self.floor_hashes.insert(check.floor, observed).is_none() {
                    self.floor_order.push_back(check.floor);
                    while self.floor_order.len() > MAX_FLOOR_HASHES {
                        if let Some(oldest) = self.floor_order.pop_front() {
                            self.floor_hashes.remove(&oldest);
                        }
                    }
                }
                match observed {
                    Some(found) if found == check.hash => CaughtUp::Done,
                    Some(_) => CaughtUp::Differs,
                    None => CaughtUp::Done,
                }
            }
            Err(_) => CaughtUp::Released,
        };
        reader.at = Lsn::ZERO;
        self.done.push_back((check.id, check.floor, how));
        true
    }

    /// One bounded round of work: runs at most one queued floor check, offers
    /// each subscriber what it has for it until the subscriber has no room,
    /// and reads one batch for the catch-ups whose turn it is. `deliver`
    /// offers one item, with the key and the place it was published at.
    /// Returns whether anything happened.
    pub fn step<A: App>(
        &mut self,
        app: &A,
        deliver: &mut dyn FnMut(&T, &Bytes, Place, &Bytes) -> Delivery,
    ) -> bool {
        if self.jobs.is_empty() && self.checks.is_empty() {
            return false;
        }
        let mut progress = self.run_check();
        if self.jobs.is_empty() {
            return progress;
        }
        let durable = self
            .readers
            .first()
            .map_or(Lsn::ZERO, |reader| reader.reader.last());
        progress |= self.hand_out(durable, deliver);
        progress |= self.read(app);
        progress
    }

    /// Offers every subscriber what is waiting for it, and ends each part
    /// that is over.
    fn hand_out(
        &mut self,
        durable: Lsn,
        deliver: &mut dyn FnMut(&T, &Bytes, Place, &Bytes) -> Delivery,
    ) -> bool {
        let mut progress = false;
        let mut at = 0;
        while at < self.jobs.len() {
            let job = &mut self.jobs[at];
            let mut how = None;
            if job.stop.load(Ordering::Acquire) {
                how = Some(CaughtUp::Stopped);
            } else {
                while let Some(item) = job.pending.front() {
                    if item.gate > durable {
                        break;
                    }
                    let place = Place::new(
                        Position {
                            partition: job.partition,
                            lsn: item.lsn,
                        },
                        item.fact,
                    );
                    match deliver(&job.token, &job.key, place, &item.body) {
                        Delivery::Taken => {
                            job.sent = job.sent.max(item.lsn);
                            job.pending.pop_front();
                            progress = true;
                        }
                        Delivery::Full => break,
                        Delivery::Gone => {
                            how = Some(CaughtUp::Stopped);
                            break;
                        }
                    }
                }
                if how.is_none() && job.pending.is_empty() && job.next > job.mark {
                    how = Some(CaughtUp::Done);
                }
            }
            match how {
                Some(how) => {
                    self.finish(at, how);
                    progress = true;
                }
                None => at += 1,
            }
        }
        progress
    }

    fn finish(&mut self, at: usize, how: CaughtUp) {
        let job = self.jobs.swap_remove(at);
        let through = match how {
            CaughtUp::Done => job.mark,
            _ => job.through(),
        };
        self.done.push_back((job.id, through, how));
    }

    /// The reader to read from `lo` with: the one that stopped closest
    /// before it, which reads on from where it is; failing that, the one
    /// used longest ago.
    fn pick_reader(&mut self, lo: Lsn) -> Option<usize> {
        let near = self
            .readers
            .iter()
            .enumerate()
            .filter(|(_, reader)| reader.at <= lo)
            .max_by_key(|(_, reader)| reader.at)
            .map(|(at, _)| at);
        let pick = near.or_else(|| {
            self.readers
                .iter()
                .enumerate()
                .min_by_key(|(_, reader)| reader.used)
                .map(|(at, _)| at)
        })?;
        self.used += 1;
        self.readers[pick].used = self.used;
        Some(pick)
    }

    /// Reads one batch for the catch-up whose turn it is, and for every
    /// other one that needs records of the same batch.
    fn read<A: App>(&mut self, app: &A) -> bool {
        let count = self.jobs.len();
        let start = self.turn % count.max(1);
        let Some(first) = (0..count)
            .map(|k| (start + k) % count)
            .find(|&k| self.jobs[k].wants_more())
        else {
            return false;
        };
        self.turn = first + 1;
        let lo = self.jobs[first].next;
        let window = Lsn(lo.0 + CATCH_UP_BATCH as u64 - 1);
        let mut cohort = Vec::new();
        let mut hi = lo;
        for (k, job) in self.jobs.iter().enumerate() {
            if job.wants_more() && job.next >= lo && job.next <= window {
                cohort.push(k);
                hi = hi.max(job.mark.min(window));
            }
        }
        let Some(r) = self.pick_reader(lo) else {
            cohort.sort_unstable();
            for k in cohort.into_iter().rev() {
                self.finish(k, CaughtUp::Released);
            }
            return true;
        };
        let rule = self.rule;
        let mut by_placement: HashMap<Bytes, Vec<usize>> = HashMap::new();
        for &k in &cohort {
            if let Ok(pk) = rule.placement_key(&self.jobs[k].key) {
                let pk_bytes = self.jobs[k].key.slice_ref(pk);
                by_placement.entry(pk_bytes).or_default().push(k);
            }
        }
        let max = (hi.0 - lo.0 + 1) as usize;
        let jobs = &mut self.jobs;
        let publish_buf = &mut self.publish_buf;
        let items = &mut self.items;
        let reader = &mut self.readers[r];
        let mut last = None;
        let mut mismatches = 0u64;
        let result = read_records(reader.reader.as_mut(), lo, max, |lsn, payload| {
            let (_, view) = crate::observer::parse_log_record(payload)
                .map_err(|error| EngineError::Record { lsn, error })?;
            let key_pk = rule.placement_key(view.key);
            if let Ok(rec_pk) = key_pk
                && let Some(ks) = by_placement.get(rec_pk)
                && ks
                    .iter()
                    .any(|&k| jobs[k].next <= lsn && lsn <= jobs[k].mark)
            {
                items.clear();
                let mut rec_mismatches = 0u64;
                let partition = jobs[ks[0]].partition;
                let codec_ctx = CodecCtx::new(partition, view.key, Position { partition, lsn });
                let fact_count = view.fact_count();
                for (idx, bytes) in view.facts().enumerate() {
                    let fact_ctx = codec_ctx.with_fact_position(idx as u32, fact_count);
                    let fact = match app
                        .decode_fact(bytes, &fact_ctx)
                        .map_err(|error| EngineError::Record { lsn, error })?
                    {
                        DecodeOutcome::Value(fact) => fact,
                        DecodeOutcome::Erased { by } => {
                            if by.partition != partition || by.lsn <= lsn {
                                return Err(EngineError::Record {
                                    lsn,
                                    error: CodecError::new(format!(
                                        "invalid erasure position: fact at partition {partition} lsn {} cannot be erased by partition {} lsn {}",
                                        lsn.0, by.partition, by.lsn.0
                                    )),
                                });
                            }
                            continue;
                        }
                        _ => {
                            return Err(EngineError::Record {
                                lsn,
                                error: CodecError::new("unsupported decode outcome"),
                            });
                        }
                    };
                    let index = u32::try_from(idx)
                        .ok()
                        .and_then(Fact::try_index)
                        .ok_or_else(|| EngineError::Record {
                            lsn,
                            error: CodecError::new("record fact index out of range"),
                        })?;
                    publish_buf.clear();
                    let mut out = Publish::new(publish_buf);
                    app.publish(view.key, &fact, &mut out);
                    for (topic, body_bytes) in publish_buf.iter() {
                        if !same_placement_key(rule, key_pk, view.key, topic) {
                            rec_mismatches = rec_mismatches.saturating_add(1);
                            continue;
                        }
                        let topic_bytes = ks.iter().find_map(|&k| {
                            let job = &jobs[k];
                            (job.next <= lsn
                                && lsn <= job.mark
                                && job.key.as_ref() == topic
                                && !job.skips(lsn, index))
                            .then(|| job.key.clone())
                        });
                        if let Some(topic_bytes) = topic_bytes {
                            items.push((topic_bytes, index, Bytes::copy_from_slice(body_bytes)));
                        }
                    }
                }
                mismatches = mismatches.saturating_add(rec_mismatches);
                for &k in ks {
                    let job = &mut jobs[k];
                    if job.next <= lsn && lsn <= job.mark {
                        for (topic, fact, item) in items.iter() {
                            if *topic != job.key || job.skips(lsn, *fact) {
                                continue;
                            }
                            job.pending.push_back(Item {
                                gate: Lsn::ZERO,
                                lsn,
                                fact: *fact,
                                body: item.clone(),
                            });
                        }
                    }
                }
            }
            last = Some(lsn);
            Ok(())
        });
        if mismatches > 0 {
            self.publish_topic_mismatches =
                self.publish_topic_mismatches.saturating_add(mismatches);
            self.pending_mismatches = self.pending_mismatches.saturating_add(mismatches);
        }
        reader.at = match (&result, last) {
            (Ok(_), Some(last)) => last.next(),
            (Ok(_), None) => reader.at,
            // Where it stopped is not known.
            (Err(_), _) => Lsn::ZERO,
        };
        if let Some(last) = last {
            // Every job of the batch has seen the records from its next one
            // up to the last read.
            for &k in &cohort {
                let job = &mut self.jobs[k];
                if job.next <= last {
                    job.next = last.min(job.mark).next();
                }
            }
        }
        match result {
            Ok(_) => last.is_some(),
            // A read that took records before the one it failed at ends no
            // part: each hands out what it took first, and the next read
            // starts at that record and fails there at once, as a read that
            // the log's own reader stops at damage does.
            Err(_) if last.is_some() => true,
            Err(error) => {
                let failed = failed_at(&error);
                // Damage is not a history let go: resuming from the same
                // position meets it again, so the subscriber is told what
                // it is, and the driver shows it in health. A record that
                // cannot be decoded is damage too: its checksum passed, so
                // it reads back the same each time.
                let how = match &error {
                    EngineError::Log(LogError::Corrupt { lsn, .. })
                    | EngineError::Record { lsn, .. } => CaughtUp::Damaged(*lsn),
                    _ => CaughtUp::Released,
                };
                let mut over: Vec<usize> = cohort
                    .into_iter()
                    .filter(|&k| failed.is_none_or(|at| self.jobs[k].next <= at))
                    .collect();
                if !over.is_empty()
                    && let CaughtUp::Damaged(at) = how
                {
                    self.damage = Some((at, error.to_string()));
                }
                over.sort_unstable();
                for k in over.into_iter().rev() {
                    self.finish(k, how);
                }
                true
            }
        }
    }
}

/// The record a read failed at, if the error says.
fn failed_at(error: &EngineError) -> Option<Lsn> {
    match error {
        EngineError::Record { lsn, .. }
        | EngineError::Log(LogError::OutOfRange(lsn))
        | EngineError::Log(LogError::Corrupt { lsn, .. }) => Some(*lsn),
        _ => None,
    }
}
