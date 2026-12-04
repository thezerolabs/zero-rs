//! What every thread of a runtime can see.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering, fence};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::Thread;

use zr_base::{CachePadded, mpsc};
use zr_cluster::DecodeError;
use zr_core::{App, PartitionId, Refusal, RefusalCode, partition_of};
use zr_engine::{BlobPins, SharedView};
use zr_io::{Clock, Doorbell};

use crate::blob::{BlobJob, BlobShared};
use crate::catchup::CatchUpLink;
use crate::config::RuntimeConfig;
use crate::edge::{EdgeShared, no_blobs};
use crate::group::GroupInbox;
use crate::request::Request;
use crate::stats::{AtomicEngineStats, PartitionStats};

/// A partition's thread is awake, or about to look at its queue.
pub(crate) const AWAKE: u8 = 0;
/// It sleeps where an unpark wakes it.
pub(crate) const PARKED: u8 = 1;
/// It sleeps in its log, where only its bell wakes it (D406).
pub(crate) const IN_RING: u8 = 2;

/// One partition, as other threads see it.
pub(crate) struct PartShared<A: App> {
    pub(crate) tx: mpsc::Sender<Request<A>>,
    /// How the thread sleeps, if it does: [`AWAKE`], [`PARKED`] or
    /// [`IN_RING`].
    pub(crate) sleeping: AtomicU8,
    pub(crate) thread: OnceLock<Thread>,
    /// The thread's bell, where there are bells.
    pub(crate) bell: OnceLock<Arc<Doorbell>>,
    pub(crate) stopped: AtomicBool,
    pub(crate) reason: Mutex<Option<String>>,
    pub(crate) sleeps: SleepCounts,
    /// The engine's counters as the partition last published them
    /// (D448). Only the partition's thread writes them, and it does so
    /// often, so they keep off the line senders read `sleeping` from.
    pub(crate) stats: CachePadded<AtomicEngineStats>,
    /// Requests refused because the queue was full. Senders write it, so it
    /// has a line of its own too.
    pub(crate) queue_refused: CachePadded<AtomicU64>,
    /// Subscriptions catching up from the log, on their way to the follower
    /// thread and back.
    pub(crate) catch_up: CatchUpLink<A>,
    /// What reaches the partition from its peers, its disk and its
    /// follower, when it is a replica of a group.
    pub(crate) group: OnceLock<Arc<GroupInbox<A>>>,
    /// The settings the system refused, each with why, for health. Written
    /// at start; read by health only.
    pub(crate) refused: Mutex<Vec<(&'static str, String)>>,
}

impl<A: App> PartShared<A> {
    pub(crate) fn new(tx: mpsc::Sender<Request<A>>) -> PartShared<A> {
        PartShared {
            tx,
            sleeping: AtomicU8::new(AWAKE),
            thread: OnceLock::new(),
            bell: OnceLock::new(),
            stopped: AtomicBool::new(false),
            reason: Mutex::new(None),
            sleeps: SleepCounts::default(),
            stats: CachePadded::default(),
            queue_refused: CachePadded::default(),
            catch_up: CatchUpLink::new(),
            group: OnceLock::new(),
            refused: Mutex::new(Vec::new()),
        }
    }

    /// Records a setting the system refused, for health.
    pub(crate) fn note_refused(&self, setting: &'static str, why: String) {
        self.refused
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push((setting, why));
    }

    /// The partition's counters, read without asking it.
    pub(crate) fn snapshot(&self) -> PartitionStats {
        PartitionStats {
            engine: self.stats.load(),
            queued: self.tx.len(),
            queue_capacity: self.tx.capacity(),
            queue_refused: self.queue_refused.load(Ordering::Relaxed),
            group: self.group.get().map(|inbox| {
                let sleeps = self.sleeps.parked.load(Ordering::Relaxed);
                Box::new(inbox.stats(sleeps))
            }),
        }
    }

    /// What a sender is told who finds the queue closed. A runtime that is
    /// shutting down closes it, and so does a partition whose thread
    /// failed while the runtime goes on: then the sender is told that the
    /// partition stopped, and why, as health is (DX11221).
    pub(crate) fn closed(&self, shutting_down_now: bool) -> Refusal {
        if shutting_down_now || !self.stopped.load(Ordering::SeqCst) {
            return shutting_down();
        }
        let reason = self
            .reason
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .unwrap_or_else(|| "the partition stopped".to_string());
        Refusal::new(RefusalCode::Stopped, reason)
    }

    /// Wakes the thread if it sleeps, for something just given to it.
    pub(crate) fn wake(&self) {
        // The partition sets `sleeping` and then looks at its queue; a
        // sender queues and then looks at `sleeping`. The fence makes sure
        // that at least one of the two sees the other.
        fence(Ordering::SeqCst);
        self.wake_if_sleeping();
    }

    /// [`wake`](Self::wake) for a caller that counts its wake-ups: calls
    /// `found` first if the thread says that it sleeps where an unpark
    /// wakes it, and returns whether it did. The thread says so before it
    /// looks whether anything waits for it, so some that are found asleep
    /// never slept. The waking itself is `wake`'s.
    pub(crate) fn wake_noting(&self, found: impl FnOnce()) -> bool {
        fence(Ordering::SeqCst);
        let asleep = self.sleeping.load(Ordering::Relaxed) == PARKED;
        if asleep {
            found();
        }
        self.wake_if_sleeping();
        asleep
    }

    /// Wakes the partition if it says it sleeps. Only for a sender that has
    /// queued and then made the fence of [`wake`](Self::wake) itself, once
    /// for everything it queued: an edge port, at the end of a turn.
    pub(crate) fn wake_if_sleeping(&self) {
        match self.sleeping.load(Ordering::Relaxed) {
            PARKED => {
                if let Some(thread) = self.thread.get() {
                    thread.unpark();
                }
            }
            // The bell is rung once for each such sleep, by the sender that
            // takes the thread out of it; the others see it awake.
            IN_RING
                if self
                    .sleeping
                    .compare_exchange(IN_RING, AWAKE, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok() =>
            {
                if let Some(bell) = self.bell.get() {
                    bell.ring();
                    self.sleeps.rung.fetch_add(1, Ordering::Relaxed);
                }
                if let Some(thread) = self.thread.get() {
                    thread.unpark();
                }
            }
            _ => {}
        }
    }
}

/// How often a partition's thread has slept, and how.
#[derive(Debug, Default)]
pub(crate) struct SleepCounts {
    pub(crate) parked: AtomicU64,
    pub(crate) naps: AtomicU64,
    pub(crate) in_ring: AtomicU64,
    pub(crate) rung: AtomicU64,
}

/// How often a partition's thread has slept so far, and how
/// ([`Handle::sleeps`](crate::Handle::sleeps)).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Sleeps {
    /// Sleeps parked, until a sender, a timer, the end of a wait for more
    /// commands (D419) or the end of a write made by a helper thread woke
    /// it.
    pub parked: u64,
    /// Short sleeps while a write was on its way to the disk, that a sender
    /// could not cut short.
    pub naps: u64,
    /// Sleeps in the log while a write was on its way, ended by the write or
    /// by a sender ringing the thread's bell, whichever came first (D406).
    pub in_ring: u64,
    /// The times a sender rang the bell.
    pub rung: u64,
}

impl SleepCounts {
    pub(crate) fn snapshot(&self) -> Sleeps {
        Sleeps {
            parked: self.parked.load(Ordering::Relaxed),
            naps: self.naps.load(Ordering::Relaxed),
            in_ring: self.in_ring.load(Ordering::Relaxed),
            rung: self.rung.load(Ordering::Relaxed),
        }
    }
}

pub(crate) struct Shared<A: App> {
    pub(crate) app: Arc<A>,
    pub(crate) cfg: RuntimeConfig,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) parts: Vec<PartShared<A>>,
    pub(crate) edges: Box<[OnceLock<Arc<EdgeShared<A>>>]>,
    pub(crate) next_edge: AtomicU32,
    pub(crate) blobs: Option<BlobShared>,
    /// Present when uploads are staged: the partitions' floors, the pin
    /// followers' horizons and what they found missing.
    pub(crate) pins: Option<Arc<BlobPins>>,
    /// The last error of the sweep of staged blobs, if its last run failed.
    pub(crate) sweep_error: Mutex<Option<String>>,
    pub(crate) views: Vec<(String, Vec<SharedView>)>,
    /// Partitions stop taking requests and wind down.
    pub(crate) shutdown: AtomicBool,
    /// Followers and workers finish and leave. Set after the partitions are
    /// done, so that followers see the whole log.
    pub(crate) workers_stop: AtomicBool,
    /// The last error of each follower that has one.
    pub(crate) follower_errors: Mutex<Vec<(PartitionId, String, String)>>,
    /// How many follower threads there are.
    pub(crate) follower_threads: usize,
    /// The messages from peers dropped because they could not be read.
    pub(crate) peer_drops: PeerDrops,
}

/// A message from a peer that this node dropped because it could not read
/// it, as [`Health::last_dropped`](crate::Health::last_dropped) lists it.
/// A later release may tell more of it, so only a runtime makes one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DroppedMessage {
    /// The replica the message said it is from, if it was long enough to
    /// say.
    pub from: Option<u16>,
    /// The version of the peer protocol of the link it came over, which it
    /// was read at.
    pub version: u16,
    /// Why it could not be read: [`DecodeError::UnknownTag`] for a message
    /// of a tag this node does not know.
    pub error: DecodeError,
}

/// How many dropped messages [`PeerDrops`] keeps.
const LAST_DROPPED: usize = 16;

/// Where the bytes of a message say its sender, after a tag of one byte,
/// the cluster of eight and the partition of four.
const SENDER_AT: usize = 13;

/// The messages from peers dropped because they could not be read: counted,
/// and the newest kept, for [`Health`](crate::Health). A message dropped
/// for the same reason from the same sender as the newest kept is counted
/// without a lock, so that a peer sending many of a kind this node does not
/// know does not make its readers wait on each other.
#[derive(Debug, Default)]
pub(crate) struct PeerDrops {
    /// Those of a tag this node does not know.
    pub(crate) unknown: AtomicU64,
    /// The others.
    pub(crate) unreadable: AtomicU64,
    /// The digest of the sender and the reason of the newest kept, 0
    /// before any: set under the lock of [`last`](Self::last).
    newest: AtomicU64,
    /// The newest of both, oldest first, at most [`LAST_DROPPED`], none
    /// with the sender and the reason of the one before it.
    pub(crate) last: Mutex<VecDeque<DroppedMessage>>,
    /// For the tests: how many drops took the slow path, the lock.
    #[cfg(test)]
    pub(crate) slow: AtomicU64,
    /// For the tests: each sender's drops of a tag this node does not know,
    /// and its others.
    #[cfg(test)]
    tally: Mutex<Vec<(Option<u16>, u64, u64)>>,
}

impl PeerDrops {
    /// Counts `message`, which came over a link that speaks `version` and
    /// could not be read for `error`, and keeps it unless the newest kept
    /// has its sender and reason.
    pub(crate) fn dropped(&self, version: u16, message: &[u8], error: DecodeError) {
        let from = message
            .get(SENDER_AT..SENDER_AT + 2)
            .map(|at| u16::from_le_bytes([at[0], at[1]]));
        let key = digest(from, error);
        #[cfg(test)]
        {
            let mut tally = self.tally.lock().unwrap_or_else(|p| p.into_inner());
            let unknown = u64::from(matches!(error, DecodeError::UnknownTag(_)));
            match tally.iter_mut().find(|(sender, _, _)| *sender == from) {
                Some(counts) => {
                    counts.1 += unknown;
                    counts.2 += 1 - unknown;
                }
                None => tally.push((from, unknown, 1 - unknown)),
            }
        }
        if self.newest.load(Ordering::Acquire) != key {
            #[cfg(test)]
            self.slow.fetch_add(1, Ordering::Relaxed);
            let mut last = self
                .last
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let like = last
                .back()
                .is_some_and(|newest| newest.from == from && newest.error == error);
            if !like {
                if last.len() >= LAST_DROPPED {
                    last.pop_front();
                }
                last.push_back(DroppedMessage {
                    from,
                    version,
                    error,
                });
            }
            self.newest.store(key, Ordering::Release);
        }
        // Counted once it, or the one like it, is kept, so that a count
        // that has been read has its message kept by the time the list is
        // read, as the reader reads the counts first.
        let counter = match error {
            DecodeError::UnknownTag(_) => &self.unknown,
            _ => &self.unreadable,
        };
        counter.fetch_add(1, Ordering::Release);
    }

    /// For the tests: the drops of the messages that named `from` as their
    /// sender, of a tag this node does not know and the others, and the
    /// newest of them.
    #[cfg(test)]
    pub(crate) fn sender(&self, from: Option<u16>) -> (u64, u64, Option<DroppedMessage>) {
        let tally = self.tally.lock().unwrap_or_else(|p| p.into_inner());
        let (unknown, others) = tally
            .iter()
            .find(|(sender, _, _)| *sender == from)
            .map_or((0, 0), |&(_, unknown, others)| (unknown, others));
        let last = self.last.lock().unwrap_or_else(|p| p.into_inner());
        let newest = last.iter().rev().find(|d| d.from == from).copied();
        (unknown, others, newest)
    }
}

/// A digest of the sender and the reason of a dropped message, never 0:
/// FNV-1a over the sender, the kind of reason and what it says. Two that
/// differ have the same digest about once in 2^64.
fn digest(from: Option<u16>, error: DecodeError) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |bytes: &[u8]| {
        for &byte in bytes {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
    };
    match from {
        Some(sender) => {
            eat(&[1]);
            eat(&sender.to_le_bytes());
        }
        None => eat(&[0]),
    }
    match error {
        DecodeError::UnknownTag(tag) => eat(&[1, tag]),
        DecodeError::UnknownVersion(version) => {
            eat(&[2]);
            eat(&version.to_le_bytes());
        }
        DecodeError::Malformed(what) => {
            eat(&[3]);
            eat(what.as_bytes());
        }
        _ => eat(&[4]),
    }
    hash.max(1)
}

impl<A: App> Shared<A> {
    pub(crate) fn partition_of(&self, key: &[u8]) -> PartitionId {
        partition_of(key, self.parts.len() as u32)
    }

    /// Queues a request for a partition, or hands it back with the reason.
    #[allow(
        clippy::result_large_err,
        reason = "the request is handed back whole so its caller can be answered; boxing it would allocate"
    )]
    pub(crate) fn send(
        &self,
        partition: PartitionId,
        request: Request<A>,
    ) -> Result<(), (Request<A>, Refusal)> {
        self.enqueue(partition, request)?;
        self.parts[partition as usize].wake();
        Ok(())
    }

    /// Queues a request for a partition without waking it, or hands it back
    /// with the reason. The sender wakes the partition later, and must:
    /// with a fence after its last request, then
    /// [`PartShared::wake_if_sleeping`], before it waits for anything.
    #[allow(
        clippy::result_large_err,
        reason = "the request is handed back whole so its caller can be answered; boxing it would allocate"
    )]
    pub(crate) fn enqueue(
        &self,
        partition: PartitionId,
        request: Request<A>,
    ) -> Result<(), (Request<A>, Refusal)> {
        let part = &self.parts[partition as usize];
        match part.tx.push(request) {
            Ok(()) => Ok(()),
            Err(request) => {
                let refusal = if part.tx.is_closed() {
                    part.closed(self.shutdown.load(Ordering::SeqCst))
                } else {
                    // A drop or an unsubscribe is not refused for this: its
                    // sender keeps it until there is room, or lets a drop
                    // go, so it is not counted.
                    if !matches!(request, Request::Drop { .. } | Request::Unsubscribe { .. }) {
                        part.queue_refused.fetch_add(1, Ordering::Relaxed);
                    }
                    Refusal::overloaded(self.cfg.engine.retry_after_ms)
                };
                Err((request, refusal))
            }
        }
    }

    /// Queues a job for the blob workers, or hands it back with the reason.
    #[allow(
        clippy::result_large_err,
        reason = "the job is handed back whole so its caller can be answered; boxing it would allocate"
    )]
    pub(crate) fn blob(&self, job: BlobJob) -> Result<(), (BlobJob, Refusal)> {
        let Some(blobs) = &self.blobs else {
            return Err((job, no_blobs()));
        };
        let waits = job.waits();
        if waits > blobs.max_blob {
            let refusal = Refusal::new(RefusalCode::TooLarge, "the blob is larger than the limit");
            return Err((job, refusal));
        }
        // The queue is bounded in jobs and, for the blobs to be stored, in
        // bytes: a blob that waits is in memory that nothing else counts.
        // It is counted before it is queued, so that the worker that takes
        // it never takes off what was not yet added.
        let refused = if blobs.admit(waits) {
            match blobs.tx.push(job) {
                Ok(()) => {
                    blobs.wake();
                    return Ok(());
                }
                Err(job) => {
                    blobs.release(waits);
                    job
                }
            }
        } else {
            job
        };
        if blobs.tx.is_closed() {
            return Err((refused, shutting_down()));
        }
        Err((refused, Refusal::overloaded(self.cfg.engine.retry_after_ms)))
    }

    pub(crate) fn edge(&self, id: u32) -> Option<&Arc<EdgeShared<A>>> {
        self.edges.get(id as usize)?.get()
    }
}

pub(crate) fn shutting_down() -> Refusal {
    Refusal::new(RefusalCode::ShuttingDown, "the runtime is shutting down")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes of a message from replica `sender` that is not whole.
    fn from(sender: u16) -> Vec<u8> {
        let mut message = vec![0u8; SENDER_AT + 2];
        message[SENDER_AT..].copy_from_slice(&sender.to_le_bytes());
        message
    }

    fn kept(drops: &PeerDrops) -> Vec<DroppedMessage> {
        let last = drops.last.lock().unwrap_or_else(|p| p.into_inner());
        last.iter().copied().collect()
    }

    #[test]
    fn a_drop_like_the_newest_kept_is_counted_and_not_kept_again() {
        let drops = PeerDrops::default();
        let unknown = DecodeError::UnknownTag(0xee);
        let cut = DecodeError::Malformed("message cut short");
        for _ in 0..20 {
            drops.dropped(1, &from(2), unknown);
        }
        assert_eq!(drops.unknown.load(Ordering::Relaxed), 20);
        assert_eq!(
            kept(&drops),
            [DroppedMessage {
                from: Some(2),
                version: 1,
                error: unknown
            }]
        );
        // Another sender, another reason, then the first again: each
        // differs from the newest kept.
        drops.dropped(1, &from(3), unknown);
        drops.dropped(1, &from(3), cut);
        drops.dropped(1, &from(3), cut);
        drops.dropped(1, &from(2), unknown);
        let senders: Vec<Option<u16>> = kept(&drops).iter().map(|d| d.from).collect();
        assert_eq!(senders, [Some(2), Some(3), Some(3), Some(2)]);
        assert_eq!(
            (
                drops.unknown.load(Ordering::Relaxed),
                drops.unreadable.load(Ordering::Relaxed)
            ),
            (22, 2)
        );
        // The newest sixteen are kept.
        for n in 0..40u16 {
            drops.dropped(1, &from(n), unknown);
        }
        let last = kept(&drops);
        assert_eq!(last.len(), LAST_DROPPED);
        assert_eq!(last.first().and_then(|d| d.from), Some(24));
        assert_eq!(last.last().and_then(|d| d.from), Some(39));
    }

    #[test]
    fn peers_alternating_reasons_drop_without_a_lock_each_with_its_own_counts_and_newest() {
        let cut = DecodeError::Malformed("message cut short");
        let after = DecodeError::Malformed("bytes after the message");
        // Each of three peers alternates two reasons, and the peers take
        // turns: no drop has the sender and the reason of the one before
        // it, nor of the one before that from its own sender.
        let reason = |peer: u16, i: u64| {
            let (a, b) = match peer {
                1 => (DecodeError::UnknownTag(0xe0), DecodeError::UnknownTag(0xe1)),
                2 => (cut, after),
                _ => (DecodeError::UnknownTag(0xe0), cut),
            };
            if i % 2 == 0 { a } else { b }
        };
        let version = |peer: u16| if peer == 3 { 2 } else { 1 };
        let newest = |peer: u16, error| {
            Some(DroppedMessage {
                from: Some(peer),
                version: version(peer),
                error,
            })
        };
        let rounds = 1000;
        let check = |drops: &PeerDrops| {
            assert_eq!(
                drops.sender(Some(1)),
                (1000, 0, newest(1, DecodeError::UnknownTag(0xe1)))
            );
            assert_eq!(drops.sender(Some(2)), (0, 1000, newest(2, after)));
            assert_eq!(drops.sender(Some(3)), (500, 500, newest(3, cut)));
            assert_eq!(drops.sender(Some(0)), (0, 0, None));
        };

        // One drop after another, the peers in turn.
        let drops = PeerDrops::default();
        for i in 0..rounds {
            for peer in 1..=3 {
                drops.dropped(version(peer), &from(peer), reason(peer, i));
            }
        }
        // The slow path was taken only to list each of the two reasons
        // that are not a tag, the first time it was seen.
        assert_eq!(drops.slow.load(Ordering::Relaxed), 2);
        check(&drops);

        // Each peer's drops on a thread of its own, as each peer's reader
        // is: a reason two of them see first at once may be listed by both
        // tries, one of which finds it listed.
        let drops = PeerDrops::default();
        std::thread::scope(|scope| {
            for peer in 1..=3u16 {
                let drops = &drops;
                scope.spawn(move || {
                    for i in 0..rounds {
                        drops.dropped(version(peer), &from(peer), reason(peer, i));
                    }
                });
            }
        });
        let slow = drops.slow.load(Ordering::Relaxed);
        assert!((2..=3).contains(&slow), "{slow}");
        check(&drops);
    }
}
