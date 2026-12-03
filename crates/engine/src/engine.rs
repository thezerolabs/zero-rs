//! The partition state machine.

use std::any::Any;
use std::collections::VecDeque;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use bytes::Bytes;
use zr_core::record::{GROUP_RECORD_MAX, RecordWriter, put_group_record, put_var};
use zr_core::{
    App, DecideCtx, Hooks, IdemKey, Log, LogError, LogReader, Lsn, PartitionId, Position, Promise,
    QueryCtx, Records, Refusal, RefusalCode, Release, Timestamp,
};

use crate::catchup::{CatchUp, CaughtUp, Job, Jobs, MAX_PASSES, Part, SPLICE_MAX};
use crate::error::EngineError;
use crate::gather::Gather;
use crate::idem::Place;
use crate::part::Core;
use crate::subs::Subs;

/// The largest record the record format can frame: a fact's length and a
/// record's fact count are written in four bytes of seven bits each.
const FORMAT_LIMIT: usize = (1 << 28) - 1;

/// The most room the buffer each fact is encoded into keeps from one record
/// to the next: 1 MiB. A fact larger than that is rare, and the buffer is let
/// go after it, so one large fact does not hold its room twice, in this
/// buffer and in the record's, until the engine stops.
const ENCODED_KEEP: usize = 1 << 20;

/// The fewest bytes a command's record takes besides its key, with its
/// frame: its version and flags, its time, the lengths of its key and its
/// reply, its fact count, and the four bytes of the frame.
const BARE_RECORD: usize = 20;

/// When an outcome is released to the caller.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum Durability {
    /// Only once every record decided before it is durable. The default. A
    /// refusal that says nothing about the state, and the stored reply to a
    /// repeat of a command that is already durable, which reveals nothing
    /// else, come out at once. A refusal that rests on the state waits as an
    /// answer does (see [`Engine::next_outcome`]).
    #[default]
    Strict,
    /// As soon as it is decided. The log still syncs every batch, but a
    /// caller can be told of something that a crash then loses.
    Relaxed,
}

/// The limits one engine works within.
#[derive(Clone, Debug)]
pub struct EngineConfig {
    /// The partition this engine is.
    pub partition: PartitionId,
    /// When outcomes are released.
    pub durability: Durability,
    /// The most outcomes of requests that may wait for the disk. Past this
    /// the engine has no room and refuses.
    pub max_waiting: usize,
    /// The most items for subscribers that may wait for the disk. Past this
    /// a subscriber is told it lagged and is removed.
    pub max_pushes: usize,
    /// The size at which the batch being built counts as full, as
    /// [`Records::framed_len`]. One more record may still be added, up to
    /// what the log takes in one append.
    pub max_batch_bytes: usize,
    /// The most records in one batch.
    pub max_batch_records: usize,
    /// The most subscriptions held, those catching up from the log
    /// included.
    pub max_subscriptions: usize,
    /// The most subscriptions that may be catching up from the log at once.
    /// A subscribe from a position past this is refused as overloaded.
    pub max_catching_up: usize,
    /// The most items held for one subscription while it catches up from
    /// the log: what is published for its key meanwhile. Past this it is
    /// told it lagged.
    pub max_parked: usize,
    /// The most bytes held in items for subscriptions catching up from the
    /// log, all of them together, each item charged its body and a little
    /// more. Past this the subscription an item does not fit for is told it
    /// lagged.
    pub max_parked_bytes: usize,
    /// The most commands remembered for idempotency.
    pub idem_entries: usize,
    /// The most bytes remembered for idempotency: the replies, and the
    /// routing keys and scopes they were sent with. A command whose routing
    /// key, scope and reply are longer together is never remembered, so a
    /// repeat of it is decided again (D147). Keep this at least the longest
    /// routing key taken (the gateway's `max_key`) plus `idem_scope_bytes`
    /// plus the longest reply the application gives.
    pub idem_bytes: usize,
    /// The most timers fired in one tick.
    pub timer_burst: usize,
    /// The retry hint given with an overload refusal, in milliseconds.
    pub retry_after_ms: u32,
    /// Whether a command's idempotency key is remembered for the scope of
    /// its caller: the tenant and the principal given with it in
    /// [`Caller`]. A caller of another scope who sends the same key with the
    /// same routing key is then decided on its own, and never given this
    /// caller's reply. On, the default, a record with an idempotency key
    /// holds the scope, in version 2 of the record format. Off, the engine
    /// writes its records as before scopes, and what it remembers of them
    /// answers any caller, as before; records of version 2 already in the
    /// log are still remembered for their scopes when they are replayed,
    /// since replay follows the record, not this setting. Either way a
    /// repeat is answered only by what its own scope sent, or by a command
    /// remembered from a record without a scope.
    ///
    /// A release before this one cannot read a record of version 2: a
    /// member that runs one and reads such a record, to replay its log or
    /// to keep its copy of the partition, stops there with an error that
    /// names the version, and cannot open the partition or take it over.
    /// So while any member of a group runs an earlier release, keep this
    /// off on every member that runs this one, and turn it on once all of
    /// them do. Upgrading the backups before the primary is not enough: a
    /// backup that is upgraded first may become the primary while another
    /// still runs the earlier release.
    pub idem_scope: bool,
    /// The longest scope a command with an idempotency key may have while
    /// `idem_scope` is on, in bytes: the tenant's length in the form of the
    /// record format's lengths, the tenant and the principal. A longer one
    /// is refused as a bad message before the command is decided. The scope
    /// counts against `idem_bytes`. The default, 512, takes the longest
    /// tenant and principal a token of `zr-auth` carries, 255 bytes each,
    /// after the tenant's length in two bytes.
    pub idem_scope_bytes: usize,
}

impl Default for EngineConfig {
    fn default() -> EngineConfig {
        EngineConfig {
            partition: 0,
            durability: Durability::Strict,
            max_waiting: 65_536,
            max_pushes: 65_536,
            max_batch_bytes: 4 << 20,
            max_batch_records: 16_384,
            max_subscriptions: 1 << 20,
            max_catching_up: 4096,
            max_parked: 4096,
            max_parked_bytes: 64 << 20,
            idem_entries: 1 << 20,
            idem_bytes: 256 << 20,
            timer_burst: 256,
            retry_after_ms: 1,
            idem_scope: true,
            idem_scope_bytes: 512,
        }
    }
}

/// Who a message is from and which key it is for.
#[derive(Copy, Clone, Debug, Default)]
pub struct Caller<'a> {
    /// The routing key.
    pub key: &'a [u8],
    /// Who sent it. Empty when unknown.
    pub principal: &'a [u8],
    /// The tenant. Empty when unknown.
    pub tenant: &'a [u8],
}

impl<'a> Caller<'a> {
    /// A caller known only by the routing key.
    pub fn key(key: &'a [u8]) -> Caller<'a> {
        Caller {
            key,
            principal: b"",
            tenant: b"",
        }
    }
}

/// What the engine says about one request, or one item for a subscriber.
pub enum Outcome<A: App> {
    /// The command was accepted. Unless the engine runs relaxed, its record
    /// is durable.
    Accepted {
        /// Where its record is. For a command that needed no record, the
        /// position the reply reflects.
        position: Position,
        /// The application's reply.
        reply: A::Reply,
        /// True if this is the stored reply of an earlier command with the
        /// same idempotency key, and nothing was decided this time.
        duplicate: bool,
    },
    /// The application turned the command down. Nothing was written.
    Rejected(A::Rejection),
    /// The answer to a query.
    Answer {
        /// The position the answer reflects.
        position: Position,
        /// The application's answer.
        answer: A::Answer,
    },
    /// The signal was passed on to the key's subscribers.
    Signalled,
    /// The subscription is in place. Everything published for the key after
    /// this position follows as [`Outcome::Push`], for the same token.
    Subscribed {
        /// The position the subscription starts after.
        position: Position,
    },
    /// The subscription has ended at the subscriber's request.
    Unsubscribed,
    /// One item for a subscriber.
    Push {
        /// The key it was published for.
        key: Bytes,
        /// The position of the record behind it, or the position current
        /// when a signal was passed on.
        position: Position,
        /// The item: what `App::publish` wrote, or a signal's payload.
        body: Bytes,
    },
    /// The subscription was dropped because items for it could not be held,
    /// or because the log no longer holds the records it was to catch up
    /// from. The subscriber should read the state again and subscribe again.
    Lagged {
        /// The key subscribed to.
        key: Bytes,
        /// Where the subscription ended. Nothing published after this
        /// position was sent.
        position: Position,
    },
    /// The subscription was ended by the engine because the partition
    /// stopped, or because its replica stopped being the primary of the
    /// partition's replication group, which the refusal says with
    /// `NotLeader`. Nothing more follows for it.
    ///
    /// Like `Lagged`, this can reach a subscriber whose `Subscribed` never
    /// did, if the partition stopped before that was durable. A notice for a
    /// subscription that is not known is to be ignored.
    Ended {
        /// The key subscribed to.
        key: Bytes,
        /// Why.
        refusal: Refusal,
    },
    /// The engine refused. The application never saw the message, or, for
    /// `Stopped`, the outcome is not known.
    Refused(Refusal),
}

impl<A: App> Outcome<A> {
    /// Whether this is the answer to a request.
    ///
    /// Every request gets exactly one answer: `Accepted`, `Rejected`,
    /// `Answer`, `Signalled`, `Subscribed`, `Unsubscribed` or `Refused`. The
    /// rest are items and notices for a subscription that is already in
    /// place: any number of `Push`, then at most one `Lagged` or `Ended`.
    pub fn is_answer(&self) -> bool {
        !matches!(
            self,
            Outcome::Push { .. } | Outcome::Lagged { .. } | Outcome::Ended { .. }
        )
    }

    /// Whether nothing more follows for the token this came out for: every
    /// outcome except `Subscribed` and `Push`.
    pub fn is_final(&self) -> bool {
        !matches!(self, Outcome::Subscribed { .. } | Outcome::Push { .. })
    }

    /// The refusal, if this is one.
    pub fn refusal(&self) -> Option<&Refusal> {
        match self {
            Outcome::Refused(r) => Some(r),
            _ => None,
        }
    }
}

impl<A: App> fmt::Debug for Outcome<A>
where
    A::Reply: fmt::Debug,
    A::Rejection: fmt::Debug,
    A::Answer: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Accepted {
                position,
                reply,
                duplicate,
            } => f
                .debug_struct("Accepted")
                .field("position", position)
                .field("reply", reply)
                .field("duplicate", duplicate)
                .finish(),
            Outcome::Rejected(r) => f.debug_tuple("Rejected").field(r).finish(),
            Outcome::Answer { position, answer } => f
                .debug_struct("Answer")
                .field("position", position)
                .field("answer", answer)
                .finish(),
            Outcome::Signalled => f.write_str("Signalled"),
            Outcome::Subscribed { position } => f
                .debug_struct("Subscribed")
                .field("position", position)
                .finish(),
            Outcome::Unsubscribed => f.write_str("Unsubscribed"),
            Outcome::Push {
                key,
                position,
                body,
            } => f
                .debug_struct("Push")
                .field("key", key)
                .field("position", position)
                .field("body", body)
                .finish(),
            Outcome::Lagged { key, position } => f
                .debug_struct("Lagged")
                .field("key", key)
                .field("position", position)
                .finish(),
            Outcome::Ended { key, refusal } => f
                .debug_struct("Ended")
                .field("key", key)
                .field("refusal", refusal)
                .finish(),
            Outcome::Refused(r) => f.debug_tuple("Refused").field(r).finish(),
        }
    }
}

impl<A: App> PartialEq for Outcome<A>
where
    A::Reply: PartialEq,
    A::Rejection: PartialEq,
    A::Answer: PartialEq,
{
    fn eq(&self, other: &Outcome<A>) -> bool {
        use Outcome::*;
        match (self, other) {
            (
                Accepted {
                    position: p1,
                    reply: r1,
                    duplicate: d1,
                },
                Accepted {
                    position: p2,
                    reply: r2,
                    duplicate: d2,
                },
            ) => p1 == p2 && r1 == r2 && d1 == d2,
            (Rejected(a), Rejected(b)) => a == b,
            (
                Answer {
                    position: p1,
                    answer: a1,
                },
                Answer {
                    position: p2,
                    answer: a2,
                },
            ) => p1 == p2 && a1 == a2,
            (Signalled, Signalled) | (Unsubscribed, Unsubscribed) => true,
            (Subscribed { position: p1 }, Subscribed { position: p2 }) => p1 == p2,
            (
                Push {
                    key: k1,
                    position: p1,
                    body: b1,
                },
                Push {
                    key: k2,
                    position: p2,
                    body: b2,
                },
            ) => k1 == k2 && p1 == p2 && b1 == b2,
            (
                Lagged {
                    key: k1,
                    position: p1,
                },
                Lagged {
                    key: k2,
                    position: p2,
                },
            ) => k1 == k2 && p1 == p2,
            (
                Ended {
                    key: k1,
                    refusal: r1,
                },
                Ended {
                    key: k2,
                    refusal: r2,
                },
            ) => k1 == k2 && r1 == r2,
            (Refused(a), Refused(b)) => a == b,
            _ => false,
        }
    }
}

/// Counters and gauges of one engine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EngineStats {
    /// Commands offered.
    pub commands: u64,
    /// Commands accepted, not counting duplicates.
    pub accepted: u64,
    /// Commands the application rejected.
    pub rejected: u64,
    /// Commands answered from the idempotency table.
    pub duplicates: u64,
    /// Queries answered.
    pub queries: u64,
    /// Signals passed on.
    pub signals: u64,
    /// Messages refused.
    pub refused: u64,
    /// Records written.
    pub records: u64,
    /// Batches made durable.
    pub batches: u64,
    /// Items queued for subscribers.
    pub pushes: u64,
    /// Subscribers dropped for lagging.
    pub lagged: u64,
    /// Timers fired.
    pub timers_fired: u64,
    /// Timers recorded as fired with nothing else, because the record of
    /// their command is longer than the log takes in one append. Each is
    /// counted once, when that record is written.
    pub timers_dropped: u64,
    /// Appends held back for more commands before they began, as a log
    /// whose appends wait for a shared full flush asks (D419).
    pub gathers: u64,
    /// Of those, the ones that began when the wait ran out.
    pub gather_timeouts: u64,
    /// Outcomes of requests waiting for the disk, now.
    pub waiting: usize,
    /// Subscriptions held, now, those catching up from the log included.
    pub subscriptions: usize,
    /// Commands remembered for idempotency, now.
    pub remembered: usize,
    /// Timers set, now.
    pub timers: usize,
    /// The last position given to a record.
    pub assigned: Lsn,
    /// The last position known durable.
    pub durable: Lsn,
    /// Whether the engine has stopped.
    pub stopped: bool,
}

/// What a panic said, for whoever is refused because of it.
fn panic_text(payload: &(dyn Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "no message".to_string()
    }
}

/// The refusal of a record that would be at least `framed` bytes, more than
/// the `hard` that one append holds.
fn too_large(framed: usize, hard: usize) -> Refusal {
    Refusal::new(
        RefusalCode::TooLarge,
        format!("the record would be at least {framed} bytes and the most is {hard}"),
    )
}

/// What one append of `log` may hold, as the engine counts it, or the
/// refusal [`EngineError::LogTooSmall`] if that is less than the engine
/// needs. Every log must take a timer's record with no facts and no key, the
/// least a due timer can be written as, so that every timer is written once
/// it leads a batch: 28 bytes. A replication group's log (`group`) must take
/// the longest group record too, so that every change of the group's members
/// can be written: [`GROUP_RECORD_MAX`] + 4 = 6,052 bytes, which a replica's
/// `max_batch_bytes` holds with the batch's header of 48 bytes from 6,100
/// on. Each is counted with its frame of four bytes, as
/// [`Records::framed_len`](zr_core::Records::framed_len) counts it.
fn fits(log: &dyn Log, group: bool) -> Result<usize, EngineError> {
    let takes = log.max_batch().min(FORMAT_LIMIT);
    let mut bare = Vec::new();
    RecordWriter::begin(&mut bare, Timestamp(0), None, Some(0), b"", b"").finish();
    let timer = bare.len() + 4;
    let floor = if takes < timer {
        Some((timer, "a timer's record with no facts and no key"))
    } else if group && takes < GROUP_RECORD_MAX + 4 {
        Some((GROUP_RECORD_MAX + 4, "the longest group record"))
    } else {
        None
    };
    match floor {
        Some((needs, record)) => Err(EngineError::LogTooSmall {
            takes,
            needs,
            record,
        }),
        None => Ok(takes),
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Class {
    /// The outcome of a request. Counted against `max_waiting`.
    Request,
    /// An item for a subscriber. Counted against `max_pushes`.
    Push,
    /// A notice to a subscriber that it was dropped. At most one per
    /// subscription, so bounded by the subscriptions.
    Notice,
    /// The `Subscribed` of the catch-up this numbers. Counted against
    /// `max_waiting`. Once it comes out, the catch-up starts.
    CatchUp(u64),
}

/// Which of the log's two points an outcome waits for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Point {
    /// Where the log's appends complete, or the durable point once it is
    /// past that: for an answer to a request made with
    /// [`Promise::Replicated`], and every item of a subscription made so.
    Settled,
    /// The durable point: for everything else.
    Durable,
}

impl Point {
    fn of(promise: Promise) -> Point {
        match promise {
            Promise::Durable => Point::Durable,
            Promise::Replicated => Point::Settled,
        }
    }
}

struct Held<A: App, T> {
    /// Released once this position has reached the point its queue waits
    /// for.
    gate: Lsn,
    /// The order it was produced in, across the two queues that wait.
    seq: u64,
    class: Class,
    token: T,
    outcome: Outcome<A>,
}

struct Commit<A: App> {
    lsn: Lsn,
    key: Vec<u8>,
    facts: Vec<A::Fact>,
}

/// Why the engine refused to write a record. A client sees the refusal
/// only.
enum Cause {
    /// The record can never be written: it is longer than the log takes in
    /// one append.
    Record,
    /// There is no room for it: the batch being built is full, and a later
    /// batch may take it, or the log has no position left for any record.
    Room,
}

/// A change of the members of the partition's replication group on its way
/// to the log ([`Engine::change`]).
struct Change {
    /// The batch that was being built when the change came. It goes to the
    /// log before the group record, and is empty once it has gone.
    before: Records,
    /// The group record, which goes alone in a batch of its own.
    record: Vec<u8>,
    /// The position of the group record.
    at: Lsn,
}

/// One partition: its state, its log, and everything decided but not yet
/// released.
///
/// `T` is the token that says where an outcome goes. The engine hands it
/// back with the outcome and otherwise only compares it, to tell one
/// subscriber from another.
pub struct Engine<A: App, T, H: Hooks<A> = ()> {
    core: Core<A>,
    hooks: H,
    log: Box<dyn Log>,
    cfg: EngineConfig,
    /// What one append may hold.
    hard: usize,
    /// The size at which the batch being built counts as full.
    soft: usize,
    now: Timestamp,
    /// The last position given to a record.
    assigned: Lsn,
    /// The last position whose append the log has completed.
    settled: Lsn,
    /// The log's durable point ([`Log::durable`]), read on every advance
    /// after the append in flight is polled. It never moves back, and on a
    /// log with two points it may be below `settled`, or pass it before the
    /// completion is collected. What rests on a record is released, and its
    /// hooks run, once it is durable.
    durable: Lsn,
    building: Records,
    /// The last position of the batch in flight.
    flying: Option<Lsn>,
    /// The change of the group's members whose record is not durable yet.
    /// While there is one, `building` holds what was decided after it, and
    /// waits for it.
    change: Option<Change>,
    /// When the next append begins, if the log asks for a wait (D419).
    gather: Gather,
    /// Outcomes that reveal nothing past the point they wait for: refusals
    /// that say nothing about the state, and the replies to repeats of
    /// commands whose records have reached that point. They come out ahead
    /// of the two queues below.
    ready: VecDeque<Held<A, T>>,
    /// Outcomes that wait for the settled point, or the durable point once
    /// it is past that (`Point::Settled`).
    at_settled: VecDeque<Held<A, T>>,
    /// Outcomes that wait for the durable point (`Point::Durable`).
    at_durable: VecDeque<Held<A, T>>,
    /// The `seq` of the next outcome queued in either.
    seq: u64,
    waiting: usize,
    /// How many requests the engine has taken ([`Engine::taken`]).
    taken: u64,
    pushes: usize,
    commits: VecDeque<Commit<A>>,
    subs: Subs<T>,
    /// The subscriptions made at the settled point, whose every item waits
    /// for that point. Kept apart from `subs`, which wait for the durable
    /// point; a subscription keeps the point it was made at.
    mem_subs: Subs<T>,
    /// Subscriptions catching up from the log.
    jobs: Jobs<T>,
    /// The catch-ups in `jobs` made at the settled point.
    mem_jobs: Vec<u64>,
    /// Catch-ups with a part to hand out, in the order they got it.
    starting: VecDeque<u64>,
    /// Catch-ups that could not park an item, while one is being parked.
    over: Vec<u64>,
    /// What every message is refused with once the engine has stopped: a
    /// `Stopped` that gives the reason, or, after a step-down, a
    /// `NotLeader` that names the primary.
    stopped: Option<Refusal>,
    /// Set while a call that runs the application or the hooks is under
    /// way. A call that panics never clears it, and the engine is poisoned
    /// from then on (DX11230).
    inside: bool,
    facts: Vec<A::Fact>,
    /// One fact as the application encodes it, into this buffer emptied
    /// first, before it is appended to its record in the batch being built.
    /// It keeps at most [`ENCODED_KEEP`] of room from one record to the next.
    encoded: Vec<u8>,
    reply: Vec<u8>,
    /// The scope of the command being decided, if it has an idempotency key
    /// and the scope is used: to write it into the record, while
    /// `idem_scope` is on, or to find the caller's own entry, while the
    /// table holds any entry for one scope. Empty when it is not taken; a
    /// scope taken is never empty.
    scope: Vec<u8>,
    body: Vec<u8>,
    lagging: Vec<T>,
    stats: EngineStats,
}

impl<A: App, T: Clone + PartialEq, H: Hooks<A>> Engine<A, T, H> {
    /// Opens a partition: restores `snapshot` if there is one, then replays
    /// the log from there to its end.
    ///
    /// Fails if the snapshot is ahead of the log, if the log no longer holds
    /// the records after the snapshot, or if a record cannot be read. None of
    /// these is repaired by guessing. Fails too, with
    /// [`EngineError::LogTooSmall`], before the snapshot or the log is read,
    /// if the log takes fewer bytes in one append than a timer's record with
    /// no facts and no key, 28 bytes with its frame.
    pub fn open(
        app: Arc<A>,
        hooks: H,
        log: Box<dyn Log>,
        snapshot: Option<(Lsn, &[u8])>,
        cfg: EngineConfig,
    ) -> Result<Engine<A, T, H>, EngineError> {
        fits(&*log, false)?;
        let core = match snapshot {
            Some((lsn, bytes)) => Core::restore(
                app,
                cfg.partition,
                cfg.idem_entries,
                cfg.idem_bytes,
                lsn,
                bytes,
            )?,
            None => Core::new(app, cfg.partition, cfg.idem_entries, cfg.idem_bytes),
        };
        Engine::from_core(core, hooks, log, cfg)
    }

    /// Opens a partition from `core`, a copy of its state made elsewhere, for
    /// example by duplicating the copy a follower keeps: replays the log from
    /// the position after the core's to the log's end.
    ///
    /// Fails as [`Engine::open`] does when the core is ahead of the log, the
    /// log no longer reaches back to it, or the log takes fewer bytes in one
    /// append than the engine needs.
    pub fn from_core(
        core: Core<A>,
        hooks: H,
        log: Box<dyn Log>,
        cfg: EngineConfig,
    ) -> Result<Engine<A, T, H>, EngineError> {
        Engine::from_core_in(core, hooks, log, cfg, false)
    }

    /// [`Engine::from_core`], on a replication group's log when `group` is
    /// on: such a log must take the longest group record too, 6,052 bytes
    /// with its frame, so that every change of the group's members can be
    /// written ([`Engine::change`]), and a smaller one is refused with
    /// [`EngineError::LogTooSmall`] before anything is replayed.
    pub(crate) fn from_core_in(
        mut core: Core<A>,
        hooks: H,
        mut log: Box<dyn Log>,
        cfg: EngineConfig,
        group: bool,
    ) -> Result<Engine<A, T, H>, EngineError> {
        if core.partition() != cfg.partition {
            return Err(EngineError::Snapshot(format!(
                "it is of partition {}, and the engine is of partition {}",
                core.partition(),
                cfg.partition
            )));
        }
        let hard = fits(&*log, group)?;
        let last = log.last();
        if core.applied > last {
            return Err(EngineError::Snapshot(format!(
                "it was taken at {}, but the log ends at {last}",
                core.applied
            )));
        }
        let first = log.first();
        if first > core.applied.next() {
            return Err(EngineError::Gap {
                expected: core.applied.next(),
                found: first,
            });
        }
        let mut failed = None;
        let replayed = log.replay(core.applied.next(), &mut |lsn, payload| {
            core.apply_record(lsn, payload).map_err(|e| {
                let detail = e.to_string();
                failed = Some(e);
                LogError::Corrupt { lsn, detail }
            })
        });
        if let Some(e) = failed {
            return Err(e);
        }
        replayed?;
        if core.applied != last {
            return Err(EngineError::Gap {
                expected: core.applied.next(),
                found: last.next(),
            });
        }

        let durable = log.durable().min(last);
        let soft = cfg.max_batch_bytes.min(hard / 2).max(1);
        let gather = Gather::new(log.shares_full_flushes());
        let now = core.at;
        Ok(Engine {
            core,
            hooks,
            log,
            hard,
            soft,
            now,
            assigned: last,
            settled: last,
            durable,
            building: Records::new(),
            flying: None,
            change: None,
            gather,
            ready: VecDeque::new(),
            at_settled: VecDeque::new(),
            at_durable: VecDeque::new(),
            seq: 0,
            waiting: 0,
            taken: 0,
            pushes: 0,
            commits: VecDeque::new(),
            subs: Subs::new(),
            mem_subs: Subs::new(),
            jobs: Jobs::new(),
            mem_jobs: Vec::new(),
            starting: VecDeque::new(),
            over: Vec::new(),
            stopped: None,
            inside: false,
            facts: Vec::new(),
            encoded: Vec::new(),
            reply: Vec::new(),
            scope: Vec::new(),
            body: Vec::new(),
            lagging: Vec::new(),
            stats: EngineStats::default(),
            cfg,
        })
    }

    // ---- what the driver may ask

    /// The partition's state, with every fact decided so far applied.
    pub fn state(&self) -> &A::State {
        self.core.state()
    }

    /// The partition's state and what the engine keeps beside it.
    pub fn core(&self) -> &Core<A> {
        &self.core
    }

    /// The hooks.
    pub fn hooks(&mut self) -> &mut H {
        &mut self.hooks
    }

    /// The partition this engine is.
    pub fn partition(&self) -> PartitionId {
        self.cfg.partition
    }

    /// The last position given to a record.
    pub fn assigned(&self) -> Lsn {
        self.assigned
    }

    /// The last position known durable: the log's durable point
    /// ([`Log::durable`]). On a log of one point it is where the last append
    /// completed, the same as [`Engine::settled`].
    pub fn durable(&self) -> Lsn {
        self.durable
    }

    /// The last position whose append the log has completed. On a log with
    /// two points it may be above [`Engine::durable`].
    pub fn settled(&self) -> Lsn {
        self.settled
    }

    /// The time the engine was last given.
    pub fn now(&self) -> Timestamp {
        self.now
    }

    /// Whether the engine has stopped, after a storage error or because it
    /// was halted.
    pub fn is_stopped(&self) -> bool {
        self.stopped.is_some()
    }

    /// Stops the engine for a reason outside it, exactly as a failed append
    /// would: everything waiting on records that are not durable is refused,
    /// every subscriber is told, and every later message is refused. The
    /// append in flight, if any, is abandoned.
    ///
    /// For the driver to call when it can no longer trust the state, for
    /// example after the application panicked, or when it has to give up
    /// waiting for the disk.
    pub fn halt(&mut self, reason: impl Into<String>) {
        self.stop(reason.into());
    }

    /// Why the engine stopped, if it has.
    pub fn stop_reason(&self) -> Option<&str> {
        self.stopped.as_ref().map(|refusal| refusal.detail.as_str())
    }

    /// Whether the application or a hook panicked inside a call on this
    /// engine: while it decided a command, applied or published its facts,
    /// or ran for a timer or after a commit. What such a call left behind
    /// cannot be trusted: the state may hold part of a record.
    ///
    /// A poisoned engine decides nothing more and answers nothing from its
    /// state. Its next call, whichever it is, stops it with
    /// [`POISONED`](crate::POISONED) as the reason, as [`Engine::halt`]
    /// would, unless its driver has halted it with a reason of its own by
    /// then. From then on it behaves as any stopped engine: requests are
    /// refused `Stopped` with the reason, [`Engine::close`] and
    /// [`Engine::reader`] fail, and what was held comes out of
    /// [`Engine::next_outcome`], refused where it rested on records that are
    /// not durable. The functions that only say what is, such as
    /// [`Engine::state`] and [`Engine::stats`], still answer, so a driver
    /// that reads the state asks here first.
    ///
    /// A panic in a query does not poison the engine: see
    /// [`Engine::query`].
    pub fn is_poisoned(&self) -> bool {
        self.inside
    }

    /// Stops the engine if an earlier call into the application never
    /// returned. First thing in every call that takes or gives anything
    /// (DX11230).
    fn check(&mut self) {
        if self.inside && self.stopped.is_none() {
            self.stop(crate::POISONED.to_string());
        }
    }

    /// Stops the engine because its replica is no longer the primary of the
    /// partition's replication group, as a failed append would stop it,
    /// except that what is refused is refused `NotLeader`, naming `leader`,
    /// the primary the replica knows of, if any. Every subscriber is told so
    /// with [`Outcome::Ended`], those catching up included, and so is every
    /// later message.
    ///
    /// A request refused this way has an unknown outcome, as after `Stopped`:
    /// the next primary may or may not keep its record. A caller that sends a
    /// command again with its idempotency key gets it decided at most once
    /// (D42).
    pub fn step_down(&mut self, leader: Option<u16>) {
        self.stop_as(Refusal::not_leader(
            leader,
            "this replica is no longer the primary of the partition",
        ));
    }

    /// How many requests the engine has taken since it was opened. A request
    /// is taken from the moment the engine holds its answer, or, for an
    /// unsubscribe that waits for a follower, the promise of one: from then
    /// on the answer comes out of [`Engine::next_outcome`], also after a
    /// halt, and nobody else may give the request another (DX11201).
    ///
    /// For a driver that catches a panic of the application. It reads the
    /// count before it offers a request. If the count has not moved when the
    /// panic is caught, the engine never took the request, the token went
    /// with the panic, and the answer is the driver's to give. If it has
    /// moved, the engine gives the answer and the driver must not.
    pub fn taken(&self) -> u64 {
        self.taken
    }

    /// Whether the engine has room for another message. A message offered
    /// when it has none is refused as overloaded, so a driver with a queue
    /// should leave the message there instead.
    ///
    /// A stopped engine always says yes, and refuses whatever it is given.
    pub fn can_accept(&self) -> bool {
        self.stopped.is_some() || (self.waiting < self.cfg.max_waiting && self.batch_has_room())
    }

    /// Closes the log at the end of a shutdown in order, when the engine is
    /// idle and has not stopped (D201). The engine is to be given nothing
    /// afterwards: an append would fail and stop it.
    pub fn close(&mut self) -> Result<(), LogError> {
        self.check();
        if self.stopped.is_some() {
            return Err(LogError::Stopped);
        }
        if !self.is_idle() {
            return Err(LogError::Busy);
        }
        self.log.close()
    }

    /// Whether an append is on its way to the log.
    pub fn is_appending(&self) -> bool {
        self.flying.is_some()
    }

    /// Waits until the append in flight may have completed, or until
    /// `timeout` has passed; without one, parks the thread for `timeout` or
    /// until it is unparked. Then [`Engine::tick`] collects what there is.
    pub fn wait(&mut self, timeout: std::time::Duration) {
        self.check();
        if self.flying.is_some() {
            self.log.wait_append(timeout);
        } else {
            std::thread::park_timeout(timeout);
        }
    }

    /// Whether [`Engine::wait`], called now on this thread, ends when the
    /// thread's bell rings, as well as when the append in flight may have
    /// completed ([`Log::wait_ends_on_bell`]).
    pub fn wait_ends_on_bell(&self) -> bool {
        self.flying.is_some() && self.log.wait_ends_on_bell()
    }

    /// Whether the batch being built is held back for more commands, as a
    /// log whose appends wait for a shared full flush asks (D419). It is
    /// written once it holds as many records as the last append carried,
    /// once it is full, or at [`Engine::next_timer`] at the latest. Until
    /// then the engine needs no ticks but for a new message.
    pub fn is_gathering(&self) -> bool {
        self.gather.until().is_some()
    }

    /// Has the engine write what it builds without waiting for more
    /// commands, from now on: for a driver that takes no more messages, as
    /// in a shutdown.
    pub fn stop_gathering(&mut self) {
        self.check();
        self.gather.end();
    }

    /// Whether there is nothing in flight, nothing to write, nothing
    /// waiting to be released, and nothing completed that is not durable yet.
    /// An idle engine needs no ticks until the next message or
    /// [`Engine::next_timer`].
    pub fn is_idle(&self) -> bool {
        self.flying.is_none()
            && self.change.is_none()
            && self.building.is_empty()
            && self.ready.is_empty()
            && self.at_settled.is_empty()
            && self.at_durable.is_empty()
            && self.durable >= self.settled
    }

    /// When the earliest timer is due, or when the batch held back for more
    /// commands is to be written ([`Engine::is_gathering`]), whichever is
    /// first.
    pub fn next_timer(&self) -> Option<Timestamp> {
        if self.stopped.is_some() {
            None
        } else {
            [self.core.timers.next_due(), self.gather.until()]
                .into_iter()
                .flatten()
                .min()
        }
    }

    /// A reader of the log for another thread. A poisoned engine gives
    /// none ([`Engine::is_poisoned`]).
    pub fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        if self.inside {
            return Err(LogError::Stopped);
        }
        self.log.reader()
    }

    /// Counters and gauges.
    pub fn stats(&self) -> EngineStats {
        let mut s = self.stats.clone();
        s.waiting = self.waiting;
        s.subscriptions = self.subscriptions();
        s.remembered = self.core.idem.len();
        s.timers = self.core.timers.len();
        s.assigned = self.assigned;
        s.durable = self.durable;
        s.stopped = self.stopped.is_some();
        (s.gathers, s.gather_timeouts) = self.gather.counts();
        s
    }

    // ---- input

    /// Gives the engine the time. Time never goes backwards: an earlier time
    /// than the last is ignored, so the times on records only increase.
    pub fn set_time(&mut self, now: Timestamp) {
        self.check();
        self.gather.clock_behind(now < self.now);
        if now > self.now {
            self.now = now;
        }
    }

    /// Decides a command.
    ///
    /// The outcome is `Accepted`, `Rejected` or `Refused`, and comes out of
    /// [`Engine::next_outcome`] once it may be released.
    ///
    /// If the application or a hook panics in here, the engine is poisoned
    /// ([`Engine::is_poisoned`]).
    pub fn command(
        &mut self,
        token: T,
        caller: &Caller<'_>,
        idem: Option<IdemKey>,
        command: A::Command,
    ) {
        self.command_with(token, caller, idem, command, Promise::Durable);
    }

    /// Decides a command, as [`Engine::command`] does, under `promise`.
    ///
    /// Under [`Promise::Replicated`] its `Accepted` is released once the
    /// records it rests on are where the log's appends complete
    /// ([`Engine::settled`]), and so is the reply to a repeat. A rejection
    /// and a refusal that rests on the state wait for the durable point
    /// whatever the promise: they say what records came to, and those may
    /// still be lost.
    pub fn command_with(
        &mut self,
        token: T,
        caller: &Caller<'_>,
        idem: Option<IdemKey>,
        command: A::Command,
        promise: Promise,
    ) {
        self.check();
        // A poisoned engine is stopped by now, and stays poisoned: the
        // call below refuses the command and runs nothing of the
        // application's.
        let poisoned = self.inside;
        self.inside = true;
        if idem.is_some() {
            // The scope its idempotency key is remembered for: the tenant
            // after its length, then the principal, so that no two callers
            // have one scope. With scopes off it is taken only while the
            // table holds an entry for one scope, which only a record written
            // with them on makes.
            self.scope.clear();
            if self.cfg.idem_scope || self.core.idem.scoped() > 0 {
                put_var(&mut self.scope, caller.tenant.len() as u64);
                self.scope.extend_from_slice(caller.tenant);
                self.scope.extend_from_slice(caller.principal);
            }
        }
        if idem.is_some() && self.cfg.idem_scope && self.scope.len() > self.cfg.idem_scope_bytes {
            self.stats.commands += 1;
            let refusal = Refusal::new(
                RefusalCode::BadMessage,
                format!(
                    "the caller's tenant and principal take {} bytes as the scope of an \
                     idempotency key, and the most is {}",
                    self.scope.len(),
                    self.cfg.idem_scope_bytes
                ),
            );
            self.refuse(token, refusal);
        } else {
            self.decide(token, caller, idem, command, Point::of(promise));
        }
        self.inside = poisoned;
    }

    fn decide(
        &mut self,
        token: T,
        caller: &Caller<'_>,
        idem: Option<IdemKey>,
        command: A::Command,
        at: Point,
    ) {
        self.stats.commands += 1;
        if let Some(refusal) = self.no_room() {
            return self.refuse(token, refusal);
        }
        let scope = (!self.scope.is_empty()).then_some(&self.scope[..]);
        let place = idem.map(|key| self.core.idem.place(key, caller.key, scope));
        if let Some(place) = place
            && let Some(entry) = self.core.idem.get_at(place, caller.key, scope)
        {
            let lsn = entry.lsn;
            let outcome = match self.core.app.decode_reply(&entry.reply) {
                Ok(reply) => Outcome::Accepted {
                    position: Position {
                        partition: self.cfg.partition,
                        lsn: entry.lsn,
                    },
                    reply,
                    duplicate: true,
                },
                Err(e) => Outcome::Refused(Refusal::new(
                    RefusalCode::Internal,
                    format!("the stored reply cannot be decoded: {e}"),
                )),
            };
            self.stats.duplicates += 1;
            // The reply rests on the first command alone. Once that has
            // reached the point this request waits for, the reply reveals
            // nothing that has not, so it waits for nothing (D161). A reply
            // that cannot be decoded is a refusal, and waits for the durable
            // point.
            let (at, gate) = match &outcome {
                Outcome::Refused(_) => (Point::Durable, Lsn::ZERO),
                _ => (at, self.gate_at(lsn)),
            };
            if lsn <= self.point(at) {
                return self.ready_at(gate, token, outcome);
            }
            return self.hold_at(at, token, outcome);
        }

        let ctx = DecideCtx::new(
            self.now,
            self.cfg.partition,
            self.assigned.next(),
            caller.key,
            caller.principal,
            caller.tenant,
        );
        let replaced = match self.hooks.before_decide(&command, &ctx) {
            Ok(replaced) => replaced,
            Err(rejection) => {
                self.stats.rejected += 1;
                return self.hold(token, Outcome::Rejected(rejection));
            }
        };
        let command = replaced.as_ref().unwrap_or(&command);
        self.facts.clear();
        let reply = match self
            .core
            .app
            .decide(&self.core.state, command, &ctx, &mut self.facts)
        {
            Ok(reply) => reply,
            Err(rejection) => {
                self.facts.clear();
                self.stats.rejected += 1;
                return self.hold(token, Outcome::Rejected(rejection));
            }
        };
        if self.facts.is_empty() && idem.is_none() {
            // Nothing to record. The reply may still rest on facts that are
            // not durable yet, so it waits for them like any other.
            self.stats.accepted += 1;
            let position = self.position();
            return self.hold_at(
                at,
                token,
                Outcome::Accepted {
                    position,
                    reply,
                    duplicate: false,
                },
            );
        }

        self.reply.clear();
        if idem.is_some() {
            self.core.app.encode_reply(&reply, &mut self.reply);
        }
        let lsn = match self.write_record(caller.key, place, None) {
            Ok(lsn) => lsn,
            Err((_, refusal)) => {
                // The application accepted the command on a state that may
                // hold records not yet durable, and the refusal tells as
                // much, so it waits for them as a rejection would.
                self.facts.clear();
                return self.refuse_held(token, refusal);
            }
        };
        self.stats.accepted += 1;
        let position = Position {
            partition: self.cfg.partition,
            lsn,
        };
        self.hold_at(
            at,
            token,
            Outcome::Accepted {
                position,
                reply,
                duplicate: false,
            },
        );
        self.publish(caller.key, position);
        self.keep_for_hooks(lsn, caller.key);
    }

    /// Answers a query from the state.
    ///
    /// `after` asks for an answer that reflects at least that position. The
    /// state always reflects every position the engine has given out, so a
    /// position beyond that is not one of this partition's and is refused,
    /// once every record decided before it is durable, as an answer would
    /// be.
    ///
    /// If the application panics while it answers, the engine takes the
    /// panic: this one query is refused `Internal` with what the panic
    /// said, and the engine goes on. A query has the state to read only, so
    /// nothing was left half done (DX11231).
    pub fn query(&mut self, token: T, caller: &Caller<'_>, after: Option<Lsn>, query: &A::Query) {
        self.query_with(token, caller, after, query, Promise::Durable);
    }

    /// Answers a query, as [`Engine::query`] does, read at the point
    /// `promise` names: under [`Promise::Replicated`] the answer is released
    /// once every record it reflects is where the log's appends complete
    /// ([`Engine::settled`]). A refusal waits for the durable point.
    pub fn query_with(
        &mut self,
        token: T,
        caller: &Caller<'_>,
        after: Option<Lsn>,
        query: &A::Query,
        promise: Promise,
    ) {
        self.check();
        if let Some(refusal) = self.no_room() {
            return self.refuse(token, refusal);
        }
        if after.is_some_and(|lsn| lsn > self.assigned) {
            // As the gateway refuses a position of another partition. It
            // tells how far the partition has gone, so it waits as the
            // answer would.
            return self.refuse_held(token, Refusal::no_such_position());
        }
        let ctx = QueryCtx::new(
            self.cfg.partition,
            self.assigned,
            caller.key,
            caller.principal,
            caller.tenant,
        );
        let (app, state) = (&self.core.app, &self.core.state);
        let answer = match catch_unwind(AssertUnwindSafe(|| app.query(state, query, &ctx))) {
            Ok(answer) => answer,
            Err(payload) => {
                let refusal = Refusal::new(
                    RefusalCode::Internal,
                    format!(
                        "the application panicked while it answered the query: {}",
                        panic_text(&*payload)
                    ),
                );
                // What the panic said came from reading the state.
                return self.refuse_held(token, refusal);
            }
        };
        self.stats.queries += 1;
        let position = self.position();
        self.hold_at(
            Point::of(promise),
            token,
            Outcome::Answer { position, answer },
        );
    }

    /// Passes `payload` on to the subscribers of `key`, in order with that
    /// key's commands. Nothing is written.
    pub fn signal(&mut self, token: T, key: &[u8], payload: Bytes) {
        self.check();
        if let Some(refusal) = self.no_room() {
            return self.refuse(token, refusal);
        }
        self.stats.signals += 1;
        let position = self.position();
        self.push_to_subscribers(key, position, payload);
        self.hold(token, Outcome::Signalled);
    }

    /// Subscribes `token` to what is published for `key`. Items follow as
    /// `Push` outcomes for the same token.
    pub fn subscribe(&mut self, token: T, key: &[u8]) {
        self.subscribe_with(token, key, Promise::Durable);
    }

    /// Subscribes, as [`Engine::subscribe`] does, read at the point
    /// `promise` names: under [`Promise::Replicated`] its `Subscribed` and
    /// every item and notice for it are released once the records they
    /// rest on are where the log's appends complete ([`Engine::settled`]).
    ///
    /// A subscription keeps the point it was made at: a token subscribed
    /// to the key already is answered `Subscribed` at that point.
    pub fn subscribe_with(&mut self, token: T, key: &[u8], promise: Promise) {
        self.check();
        if let Some(refusal) = self.no_room() {
            return self.refuse(token, refusal);
        }
        let at = match self.point_of_subscription(&token, key) {
            Some(at) => at,
            None => {
                if self.subscriptions() >= self.cfg.max_subscriptions {
                    return self.refuse(token, Refusal::overloaded(self.cfg.retry_after_ms));
                }
                let at = Point::of(promise);
                let gate = self.gate();
                self.subs_at(at).add(key, token.clone(), gate);
                at
            }
        };
        let position = self.position();
        self.hold_at(at, token, Outcome::Subscribed { position });
    }

    /// Subscribes `token` to what is published for `key` after `after`, a
    /// position of this partition: everything published for the key since,
    /// in the order it was decided and once each, then everything published
    /// from now on, as `Push` outcomes for the same token.
    ///
    /// What came before now is read from the log, but not here: once the
    /// `Subscribed` comes out, [`Engine::take_catch_up`] hands the reading
    /// out for a [`CatchUpFollower`](crate::CatchUpFollower) on another
    /// thread, and the items published meanwhile wait for it to report with
    /// [`Engine::caught_up`]. Only records that are durable are read.
    ///
    /// A position the log no longer holds the records after (D48) gets a
    /// `Subscribed` and then at once `Lagged`, at the first position the log
    /// holds. A position the partition has not reached is refused, once
    /// every record decided before it is durable, and so is (at once) a
    /// token already subscribed to the key. Over `max_catching_up`
    /// catch-ups at once, the subscribe is refused as overloaded.
    ///
    /// A record that publishes several items gives each its position, so a
    /// subscriber that resumes after a position gets none of that record's
    /// items again. Signals are not in the log and are not caught up on.
    pub fn subscribe_after(&mut self, token: T, key: &[u8], after: Lsn) {
        self.subscribe_after_with(token, key, after, Promise::Durable);
    }

    /// Subscribes after a position, as [`Engine::subscribe_after`] does,
    /// read at the point `promise` names, as [`Engine::subscribe_with`]
    /// says. The history is read from the log as far as it is durable.
    pub fn subscribe_after_with(&mut self, token: T, key: &[u8], after: Lsn, promise: Promise) {
        self.check();
        if let Some(refusal) = self.no_room() {
            return self.refuse(token, refusal);
        }
        if after > self.assigned {
            // As the gateway refuses a position of another partition, and
            // held as the query's refusal is.
            return self.refuse_held(token, Refusal::no_such_position());
        }
        if after == self.assigned {
            return self.subscribe_with(token, key, promise);
        }
        if self.is_subscribed(&token, key) || self.jobs.find(&token, key).is_some() {
            return self.refuse(
                token,
                Refusal::new(RefusalCode::BadMessage, "already subscribed to the key"),
            );
        }
        let partition = self.cfg.partition;
        let position = Position {
            partition,
            lsn: after,
        };
        let at = Point::of(promise);
        let gate = self.gate();
        let first = self.log.first();
        if after.next() < first {
            // The records after it are gone (D48).
            self.hold_at(at, token.clone(), Outcome::Subscribed { position });
            self.stats.lagged += 1;
            self.push_held(
                at,
                gate,
                Class::Notice,
                token,
                Outcome::Lagged {
                    key: Bytes::copy_from_slice(key),
                    position: Position {
                        partition,
                        lsn: first,
                    },
                },
            );
            return;
        }
        if self.subscriptions() >= self.cfg.max_subscriptions
            || self.jobs.len() >= self.cfg.max_catching_up
        {
            return self.refuse(token, Refusal::overloaded(self.cfg.retry_after_ms));
        }
        let key = Bytes::copy_from_slice(key);
        let id = self
            .jobs
            .add(Job::new(token.clone(), key, after, self.assigned, gate));
        if at == Point::Settled {
            self.mem_jobs.push(id);
        }
        self.waiting += 1;
        self.taken += 1;
        self.push_held(
            at,
            gate,
            Class::CatchUp(id),
            token,
            Outcome::Subscribed { position },
        );
    }

    /// Ends the subscription of `token` to `key`. The token must equal the
    /// one that subscribed. Answers `Unsubscribed` whether or not there was
    /// such a subscription.
    ///
    /// A subscription catching up is answered once its follower has
    /// stopped, so that nothing comes for it after the answer.
    pub fn unsubscribe(&mut self, token: T, key: &[u8]) {
        self.check();
        if let Some(refusal) = &self.stopped {
            let refusal = refusal.clone();
            return self.refuse(token, refusal);
        }
        // Answered at the subscription's point, after its last item.
        let mut at = Point::Durable;
        if let Some(id) = self.jobs.find(&token, key) {
            if let Some(job) = self.jobs.get_mut(id)
                && job.running
            {
                job.unsubscribes += 1;
                job.halt();
                // Answered when the follower reports.
                self.waiting += 1;
                self.taken += 1;
                return;
            }
            at = self.point_of_job(id);
            self.remove_job(id);
        }
        if self.mem_subs.remove(key, &token) {
            at = Point::Settled;
        } else {
            self.subs.remove(key, &token);
        }
        self.hold_at(at, token, Outcome::Unsubscribed);
    }

    /// Removes the subscription of `token` to `key` without saying anything
    /// to it. For a subscriber that has gone away, or one the driver has
    /// already told that it lagged. Returns whether there was one.
    ///
    /// A subscription catching up is told to stop, and is gone once its
    /// follower has reported.
    pub fn drop_subscription(&mut self, token: &T, key: &[u8]) -> bool {
        self.check();
        if let Some(id) = self.jobs.find(token, key) {
            if let Some(job) = self.jobs.get_mut(id)
                && job.running
            {
                job.dropped = true;
                job.halt();
            } else {
                self.remove_job(id);
            }
            return true;
        }
        self.subs.remove(key, token) || self.mem_subs.remove(key, token)
    }

    /// The next part of a catch-up to hand to a
    /// [`CatchUpFollower`](crate::CatchUpFollower), if there is one. Call
    /// after [`Engine::next_outcome`] has nothing more, and hand each part
    /// over only after everything that came out before it has been
    /// delivered: the `Subscribed` of a catch-up comes out before its first
    /// part, and the subscriber must get it first.
    pub fn take_catch_up(&mut self) -> Option<CatchUp<T>> {
        self.check();
        while let Some(id) = self.starting.pop_front() {
            let assigned = self.assigned;
            let Some(job) = self.jobs.get_mut(id) else {
                continue;
            };
            if job.running {
                continue;
            }
            if job.is_ending() {
                self.end_catch_up(id, CaughtUp::Stopped);
                continue;
            }
            job.running = true;
            job.parts += 1;
            let history = job.parts == 1;
            job.part_mark = if history { job.mark } else { assigned };
            let token = job.token.clone();
            let key = job.key.clone();
            let stop = job.stop.clone();
            let (after, mark) = (job.after, job.part_mark);
            let part = if history {
                Part::Log { after, mark }
            } else {
                Part::Items {
                    mark,
                    items: self.jobs.unpark(id).into(),
                }
            };
            return Some(CatchUp {
                id,
                token,
                key,
                partition: self.cfg.partition,
                stop,
                part,
            });
        }
        None
    }

    /// Takes the report of a [`CatchUpFollower`](crate::CatchUpFollower) on
    /// a part of a catch-up: its number, the position after which nothing
    /// published for the key was handed to the subscriber, and how the part
    /// ended. Everything the follower handed to the subscriber must have
    /// been delivered before this is called.
    ///
    /// After a part that was done, the subscription joins the live items,
    /// the ones parked meanwhile first. If more than a few were parked,
    /// they are handed out as another part first, a few times at most;
    /// past that the subscriber is told it lagged. A report on a catch-up
    /// that has ended is ignored.
    pub fn caught_up(&mut self, id: u64, through: Lsn, how: CaughtUp) {
        self.check();
        let Some(job) = self.jobs.get_mut(id) else {
            return;
        };
        if !job.running {
            return;
        }
        job.running = false;
        job.sent = job.sent.max(through);
        if how != CaughtUp::Done || job.is_ending() {
            return self.end_catch_up(id, how);
        }
        job.sent = job.part_mark;
        if job.parked.len() <= SPLICE_MAX {
            return self.splice(id);
        }
        if job.parts > MAX_PASSES {
            job.lagged = true;
            return self.end_catch_up(id, how);
        }
        self.starting.push_back(id);
    }

    /// Ends a subscription as [`Engine::drop_subscription`] does, and also
    /// discards the items for it that are waiting to come out, so that
    /// nothing more comes out for it. For a subscriber that is told it fell
    /// behind: that notice must be the last thing it gets. Returns whether
    /// the subscription was there.
    ///
    /// Costs a pass over the outcomes held, so it is for the rare case; an
    /// ordinary end of a subscription is a drop.
    pub fn cut_subscription(&mut self, token: &T, key: &[u8]) -> bool {
        self.check();
        let found = self.subs.remove(key, token) || self.mem_subs.remove(key, token);
        if self.pushes > 0 {
            let theirs = |h: &Held<A, T>| {
                matches!(h.class, Class::Push)
                    && h.token == *token
                    && matches!(&h.outcome, Outcome::Push { key: k, .. } if k.as_ref() == key)
            };
            for queue in [&mut self.at_settled, &mut self.at_durable] {
                let before = queue.len();
                queue.retain(|h| !theirs(h));
                self.pushes -= before - queue.len();
            }
        }
        found
    }

    /// Writes a change of the members of the partition's replication group
    /// into the log. `body` is the change as the replica handed it out; the
    /// engine makes the group record of it, with its own time, at the next
    /// position, and returns that position.
    ///
    /// The record goes to the log alone in a batch of its own
    /// ([`Log::begin_change`]), in its place among the records. The batch
    /// being built, which holds what was decided before the change, is set
    /// aside and goes first, without waiting for more commands. Then the
    /// record goes. Whatever is decided from now on is built into a batch
    /// that waits until the record is durable, which on a replica's log is
    /// when the group has committed the change. Until then that batch fills
    /// and, once it is full, a command is refused `Overloaded`, as when the
    /// log is slow. Call [`Engine::tick`] after this, as after a message.
    ///
    /// To the partition the record is one with no key, no reply and no
    /// facts: it takes its position and its time, and changes nothing else.
    ///
    /// A timer that fires while the change is pending has its record after
    /// the group record. The timers due when the change comes are fired here,
    /// first into the batch begun after the group record, ahead of whatever
    /// is decided after the change; those that fall due later go into that
    /// batch too, or lead the one after it.
    ///
    /// So `change` runs the application: a panic of it while a timer fires
    /// unwinds out of `change`, as out of [`Engine::tick`], and call it
    /// where a panic of `tick` is caught. What it leaves behind is a
    /// poisoned engine ([`Engine::is_poisoned`]): the group record has its
    /// position, but neither it nor the batch set aside before it ever goes
    /// to the log, and the next call stops the engine, refusing everything
    /// held. The change is lost with the engine, and is made again on the
    /// engine built after it.
    ///
    /// Refused, with nothing changed: when the engine has stopped; while an
    /// earlier change is not durable; when the log has no position left;
    /// when `body` is not the body of a group record, which has from 1 to
    /// [`GROUP_BODY_MAX`](zr_core::record::GROUP_BODY_MAX) bytes; and when
    /// the record is longer than a batch of the log may be.
    ///
    /// The log fails the record's append as it fails any other: when its
    /// replica is no longer the primary the engine steps down, and after
    /// any other failure it stops. A log that is not a replication group's
    /// takes no such record, so on one the engine stops at the next tick.
    pub fn change(&mut self, body: &[u8]) -> Result<Lsn, Refusal> {
        self.check();
        if let Some(refusal) = &self.stopped {
            return Err(refusal.clone());
        }
        if self.change.is_some() {
            return Err(Refusal {
                detail: "an earlier change of the group's members is on its way to the log".into(),
                ..Refusal::overloaded(self.cfg.retry_after_ms)
            });
        }
        if self.assigned.0 >= u64::MAX - 1 {
            // No record takes the last position there is (D478).
            return Err(Refusal::new(
                RefusalCode::Internal,
                "the log has no position left for another record",
            ));
        }
        let mut record = Vec::new();
        put_group_record(&mut record, self.now, body)
            .map_err(|e| Refusal::new(RefusalCode::BadMessage, e.to_string()))?;
        let framed = record.len() + 4;
        if framed > self.hard {
            return Err(Refusal::new(
                RefusalCode::TooLarge,
                format!(
                    "the record would be {framed} bytes and the most is {}",
                    self.hard
                ),
            ));
        }
        // The record has its position from here on. What was being built
        // holds the positions below it, and what is decided next gets those
        // above it.
        let at = self.assigned.next();
        self.core
            .commit(at, self.now, b"", None, None, b"", &[], false);
        self.assigned = at;
        self.stats.records += 1;
        if H::AFTER_COMMIT {
            self.commits.push_back(Commit {
                lsn: at,
                key: Vec::new(),
                facts: Vec::new(),
            });
        }
        self.change = Some(Change {
            before: std::mem::take(&mut self.building),
            record,
            at,
        });
        // The timers due now lead the batch begun after the group record,
        // ahead of anything decided from here on.
        let poisoned = self.inside;
        self.inside = true;
        self.fire_timers(self.cfg.timer_burst);
        self.inside = poisoned;
        Ok(at)
    }

    // ---- progress

    /// Moves things along: collects the append in flight, fires due timers,
    /// and starts the next append unless the batch is held back for more
    /// commands, then fires the due timers that found no room into the new
    /// batch, ahead of anything else. Returns whether anything happened.
    ///
    /// Never blocks. Call it after offering messages, and keep calling while
    /// [`Engine::is_idle`] is false; while [`Engine::is_gathering`], only
    /// after a new message or at [`Engine::next_timer`].
    ///
    /// If the application or a hook panics in here, the engine is poisoned
    /// ([`Engine::is_poisoned`]).
    pub fn tick(&mut self) -> bool {
        self.check();
        let poisoned = self.inside;
        self.inside = true;
        let progress = self.advance();
        self.inside = poisoned;
        progress
    }

    fn advance(&mut self) -> bool {
        if self.stopped.is_some() {
            return false;
        }
        let mut progress = false;
        if let Some(last) = self.flying {
            match self.log.poll_append() {
                None => {}
                Some(Ok(lsn)) if lsn == last => {
                    self.flying = None;
                    self.settled = lsn;
                    self.stats.batches += 1;
                    self.gather.ended(self.now);
                    if self.change.as_ref().is_some_and(|c| c.at == lsn) {
                        // The group record's append has completed: what was
                        // built meanwhile is the next to go.
                        self.change = None;
                    }
                    progress = true;
                }
                Some(Ok(lsn)) => {
                    self.stop(format!(
                        "the log reports {lsn} durable where {last} was expected"
                    ));
                    return true;
                }
                Some(Err(e)) => {
                    self.failed(e);
                    return true;
                }
            }
        }
        // Read after the poll, so that a log of one point is durable where
        // its append just completed. It may pass the batch in flight, whose
        // completion is not yet collected, but never what the engine has
        // given the log: records another writer put there are not taken for
        // its own (as at open).
        let durable = self.log.durable().min(self.flying.unwrap_or(self.settled));
        if durable > self.durable {
            self.durable = durable;
            self.run_after_commit();
            progress = true;
        }
        let fired = self.fire_timers(self.cfg.timer_burst);
        progress |= fired > 0;
        if self.flying.is_none()
            && let Some(change) = &mut self.change
        {
            // The batch set aside goes first and waits for no more commands;
            // then the group record, alone. Each flies with its own last
            // position, which is not the last one given out: what is built
            // meanwhile comes after both.
            let (began, last, records) = if change.before.is_empty() {
                (self.log.begin_change(&change.record), change.at, 1)
            } else {
                let began = self.log.begin_append(&change.before);
                let records = change.before.len();
                change.before.clear();
                (began, Lsn(change.at.0 - 1), records)
            };
            match began {
                Ok(()) => {
                    self.flying = Some(last);
                    self.gather.began(self.now, records);
                    progress = true;
                }
                Err(e) => {
                    self.failed(e);
                    return true;
                }
            }
        }
        if self.flying.is_none() && !self.building.is_empty() && !self.hold_back() {
            match self.log.begin_append(&self.building) {
                Ok(()) => {
                    self.flying = Some(self.assigned);
                    self.gather.began(self.now, self.building.len());
                    self.building.clear();
                    progress = true;
                    // The due timers that found no room lead the batch begun
                    // now, which is empty: no command goes ahead of them.
                    // Those that do not fit beside the ones ahead of them
                    // lead the batch after this one.
                    self.fire_timers(self.cfg.timer_burst - fired);
                }
                Err(e) => {
                    self.failed(e);
                    return true;
                }
            }
        }
        progress
    }

    /// How many outcomes the engine holds, waiting or ready to come out:
    /// answers, items for subscribers and notices.
    pub fn held(&self) -> usize {
        self.ready.len() + self.at_settled.len() + self.at_durable.len()
    }

    /// Ends every subscription, telling each subscriber once with
    /// [`Outcome::Ended`] and `refusal`. The notices come out in order with
    /// everything else, after what was produced before them. For a driver
    /// that is shutting down.
    ///
    /// Subscriptions catching up end too, and their followers are told to
    /// stop. A follower may still hand its subscriber an item or two before
    /// it sees that. Those that land after the notice are the driver's to
    /// drop, as it drops anything for a subscription that has ended.
    pub fn end_subscriptions(&mut self, refusal: Refusal) {
        self.check();
        let gate = self.gate();
        // Each notice waits at its subscription's point, those made at the
        // settled point first.
        for at in [Point::Settled, Point::Durable] {
            for (key, token, _) in self.subs_at(at).drain() {
                self.push_held(
                    at,
                    gate,
                    Class::Notice,
                    token,
                    Outcome::Ended {
                        key,
                        refusal: refusal.clone(),
                    },
                );
            }
        }
        for id in self.jobs.ids() {
            let at = self.point_of_job(id);
            let Some(job) = self.remove_job(id) else {
                continue;
            };
            job.halt();
            // Counted in `waiting` when they came.
            for _ in 0..job.unsubscribes {
                self.push_held(
                    at,
                    gate,
                    Class::Request,
                    job.token.clone(),
                    Outcome::Unsubscribed,
                );
            }
            if job.dropped || job.unsubscribes > 0 {
                continue;
            }
            self.push_held(
                at,
                gate,
                Class::Notice,
                job.token,
                Outcome::Ended {
                    key: job.key,
                    refusal: refusal.clone(),
                },
            );
        }
        self.starting.clear();
    }

    /// The next outcome that may be released, with the token it is for.
    ///
    /// A refusal that says nothing about the state (a full queue, a stopped
    /// engine, a bound on subscriptions) and the reply to a repeat of a
    /// durable command, which reveals only durable facts, come out at once,
    /// ahead of whatever waits for the log. Everything else comes out in the
    /// order it was produced; under [`Durability::Strict`], none of it before
    /// every record decided before it is durable, or, for an answer to a
    /// request made with [`Promise::Replicated`] and for every item of a
    /// subscription made so, where the log's appends complete
    /// ([`Engine::settled`]). That includes a refusal
    /// that rests on the state: of a command the application accepted whose
    /// record cannot be written, of a read after a position the partition
    /// has not reached, and of a query the application panicked while
    /// answering.
    pub fn next_outcome(&mut self) -> Option<(T, Outcome<A>)> {
        self.next_released()
            .map(|(token, outcome, _)| (token, outcome))
    }

    /// The next outcome that may be released, as [`Engine::next_outcome`]
    /// gives it, with what its release promised: `Replicated` when the
    /// records it rests on are not all durable yet, which only an answer to
    /// a request made with [`Promise::Replicated`] or an item of a
    /// subscription made so can be, and otherwise `Durable`; and the
    /// durable point then.
    pub fn next_released(&mut self) -> Option<(T, Outcome<A>, Release)> {
        self.check();
        let held = match self.ready.pop_front() {
            Some(ready) => ready,
            None => {
                // The front of each queue that may go, the one produced
                // first if both may. Once stopped, everything may.
                let stopped = self.stopped.is_some();
                let (settled, durable) = (self.point(Point::Settled), self.durable);
                let settled = self
                    .at_settled
                    .front()
                    .filter(|h| stopped || h.gate <= settled)
                    .map(|h| h.seq);
                let durable = self
                    .at_durable
                    .front()
                    .filter(|h| stopped || h.gate <= durable)
                    .map(|h| h.seq);
                match (settled, durable) {
                    (Some(s), Some(d)) if s < d => self.at_settled.pop_front()?,
                    (_, Some(_)) => self.at_durable.pop_front()?,
                    (Some(_), None) => self.at_settled.pop_front()?,
                    (None, None) => return None,
                }
            }
        };
        match held.class {
            Class::Request => self.waiting -= 1,
            Class::Push => self.pushes -= 1,
            Class::Notice => {}
            Class::CatchUp(id) => {
                self.waiting -= 1;
                if let Some(job) = self.jobs.get_mut(id) {
                    job.started = true;
                    self.starting.push_back(id);
                }
            }
        }
        let promise = if held.gate > self.durable {
            Promise::Replicated
        } else {
            Promise::Durable
        };
        let release = Release {
            promise,
            durable_through: self.durable,
        };
        Some((held.token, held.outcome, release))
    }

    // ---- inside

    fn position(&self) -> Position {
        Position {
            partition: self.cfg.partition,
            lsn: self.assigned,
        }
    }

    fn batch_has_room(&self) -> bool {
        self.building.len() < self.cfg.max_batch_records && self.building.framed_len() < self.soft
    }

    /// Whether the batch being built waits for more commands before it is
    /// written (D419). A batch the engine can add nothing more to does
    /// not.
    fn hold_back(&mut self) -> bool {
        let full = !self.can_accept();
        self.gather.hold(self.now, self.building.len(), full)
    }

    /// The position that must be durable before something produced now may
    /// be released.
    fn gate(&self) -> Lsn {
        self.gate_at(self.assigned)
    }

    /// The gate of something that rests on the records up to `lsn`.
    fn gate_at(&self, lsn: Lsn) -> Lsn {
        match self.cfg.durability {
            Durability::Strict => lsn,
            Durability::Relaxed => Lsn::ZERO,
        }
    }

    /// How far the records are that what waits at `at` may rest on.
    fn point(&self, at: Point) -> Lsn {
        match at {
            Point::Settled => self.settled.max(self.durable),
            Point::Durable => self.durable,
        }
    }

    /// Every subscription, in place or catching up.
    fn subscriptions(&self) -> usize {
        self.subs.len() + self.mem_subs.len() + self.jobs.len()
    }

    /// The subscriptions whose items wait at `at`.
    fn subs_at(&mut self, at: Point) -> &mut Subs<T> {
        match at {
            Point::Settled => &mut self.mem_subs,
            Point::Durable => &mut self.subs,
        }
    }

    /// The point the subscription of `token` to `key` was made at, if there
    /// is one, in place or catching up.
    fn point_of_subscription(&self, token: &T, key: &[u8]) -> Option<Point> {
        let has = |subs: &Subs<T>| {
            subs.get(key)
                .is_some_and(|sub| sub.tokens.iter().any(|(t, _)| t == token))
        };
        if has(&self.subs) {
            Some(Point::Durable)
        } else if has(&self.mem_subs) {
            Some(Point::Settled)
        } else {
            self.jobs.find(token, key).map(|id| self.point_of_job(id))
        }
    }

    /// The point the catch-up `id` was made at.
    fn point_of_job(&self, id: u64) -> Point {
        if self.mem_jobs.contains(&id) {
            Point::Settled
        } else {
            Point::Durable
        }
    }

    fn remove_job(&mut self, id: u64) -> Option<Job<T>> {
        if let Some(at) = self.mem_jobs.iter().position(|&j| j == id) {
            self.mem_jobs.swap_remove(at);
        }
        self.jobs.remove(id)
    }

    fn no_room(&self) -> Option<Refusal> {
        if let Some(refusal) = &self.stopped {
            return Some(refusal.clone());
        }
        if self.waiting >= self.cfg.max_waiting {
            return Some(Refusal::overloaded(self.cfg.retry_after_ms));
        }
        None
    }

    /// Holds the outcome of a request until the durable point covers every
    /// record decided so far.
    fn hold(&mut self, token: T, outcome: Outcome<A>) {
        self.hold_at(Point::Durable, token, outcome);
    }

    /// Holds the outcome of a request until the point `at` names covers
    /// every record decided so far.
    fn hold_at(&mut self, at: Point, token: T, outcome: Outcome<A>) {
        let gate = self.gate();
        self.waiting += 1;
        self.taken += 1;
        self.push_held(at, gate, Class::Request, token, outcome);
    }

    fn push_held(&mut self, at: Point, gate: Lsn, class: Class, token: T, outcome: Outcome<A>) {
        let seq = self.seq;
        self.seq += 1;
        let queue = match at {
            Point::Settled => &mut self.at_settled,
            Point::Durable => &mut self.at_durable,
        };
        queue.push_back(Held {
            gate,
            seq,
            class,
            token,
            outcome,
        });
    }

    /// A refusal that says nothing about the state waits for nothing.
    fn refuse(&mut self, token: T, refusal: Refusal) {
        self.stats.refused += 1;
        self.ready_now(token, Outcome::Refused(refusal));
    }

    /// A refusal that rests on the state, which may hold records not yet
    /// durable, waits for them as an answer would.
    fn refuse_held(&mut self, token: T, refusal: Refusal) {
        self.stats.refused += 1;
        self.hold(token, Outcome::Refused(refusal));
    }

    /// Queues the outcome of a request that reveals nothing that is not
    /// durable, to come out ahead of whatever waits for the log.
    fn ready_now(&mut self, token: T, outcome: Outcome<A>) {
        self.ready_at(Lsn::ZERO, token, outcome);
    }

    /// Queues the outcome of a request that reveals nothing past the point
    /// it waits for, which has reached `gate` already: it comes out ahead of
    /// whatever waits for the log, and its release says whether `gate` is
    /// durable.
    fn ready_at(&mut self, gate: Lsn, token: T, outcome: Outcome<A>) {
        self.waiting += 1;
        self.taken += 1;
        self.ready.push_back(Held {
            gate,
            seq: 0,
            class: Class::Request,
            token,
            outcome,
        });
    }

    /// Encodes the record for `self.facts` and `self.reply` into the batch
    /// being built, and only if it fits applies the facts and keeps the
    /// record there. On a refusal nothing has changed, and the `Cause` says
    /// whether the record can never be written or there is no room for it.
    fn write_record(
        &mut self,
        key: &[u8],
        idem: Option<Place>,
        timer: Option<u64>,
    ) -> Result<Lsn, (Cause, Refusal)> {
        if self.assigned.0 >= u64::MAX - 1 {
            // No record takes the last position there is, and the log ends
            // just before it (D478).
            return Err((
                Cause::Room,
                Refusal::new(
                    RefusalCode::Internal,
                    "the log has no position left for another record",
                ),
            ));
        }
        // The key's length is known before anything is written: a key that
        // takes its record past what one append holds, whatever else the
        // record has, is refused before a byte of it is copied.
        let least = key.len().saturating_add(BARE_RECORD);
        if least > self.hard {
            return Err((Cause::Record, too_large(least, self.hard)));
        }
        // The record is written straight into the batch being built, after
        // the records already there, and taken out again if it is refused.
        let start = self.building.byte_len();
        let hard = self.hard;
        let mut over = None;
        let scoped = idem.map(|place| (place.key(), &self.scope[..]));
        let (idem_scope, now, reply) = (self.cfg.idem_scope, self.now, &self.reply[..]);
        let (facts, app, encoded) = (&self.facts, &self.core.app, &mut self.encoded);
        self.building.push_with(|out| {
            let mut writer = match scoped {
                Some(_) if idem_scope => {
                    RecordWriter::begin_scoped(out, now, scoped, timer, key, reply)
                }
                _ => RecordWriter::begin(out, now, idem.map(Place::key), timer, key, reply),
            };
            // Each fact is encoded into a buffer of its own, emptied first,
            // and only then appended to the record. Whatever the encoder does
            // to the buffer it is handed, it reaches no byte of the batch: an
            // encoder written as if its buffer were empty is right, and none
            // can cut or overwrite the facts before its own, the record's head
            // or the records before it. A fact that would take the record past
            // what one append holds is not appended at all, so a fact too
            // large to write is held once, in `encoded`, and never copied.
            for fact in facts {
                encoded.clear();
                app.encode_fact(fact, encoded);
                let encoded = &encoded[..];
                writer.fact(|out| {
                    // The record so far holds the fact's length already, and
                    // finishing the record adds nothing to it.
                    let framed = (out.len() - start)
                        .saturating_add(encoded.len())
                        .saturating_add(4);
                    if framed > hard {
                        over = Some(framed);
                    } else {
                        out.extend_from_slice(encoded);
                    }
                });
                if over.is_some() {
                    break;
                }
            }
            writer.finish();
        });
        if self.encoded.capacity() > ENCODED_KEEP {
            // The room of one rare large fact is not kept for every record
            // after it.
            self.encoded = Vec::new();
        }

        let framed = over.unwrap_or(self.building.byte_len() - start + 4);
        if framed > self.hard {
            self.building.pop();
            // What was written of the record, a reply longer than one append
            // for one, may have grown the batch buffer past what one append
            // holds. That room is given back here, and not kept until the
            // engine stops. A record refused for want of room below wrote no
            // more than one append, so the batch buffer it grew is bounded by
            // the log, not by the command, and keeps its room for the next.
            self.building.shrink_to(self.hard);
            return Err((Cause::Record, too_large(framed, self.hard)));
        }
        // The batch holds the record already: it had room if it holds no
        // more records than it may, and no more bytes.
        if self.building.len() > self.cfg.max_batch_records
            || self.building.framed_len() > self.hard
        {
            self.building.pop();
            return Err((Cause::Room, Refusal::overloaded(self.cfg.retry_after_ms)));
        }
        let lsn = self.assigned.next();
        self.core.commit(
            lsn,
            self.now,
            key,
            idem.map(|place| (place, self.cfg.idem_scope.then_some(&self.scope[..]))),
            timer,
            &self.reply,
            &self.facts,
            false,
        );
        self.assigned = lsn;
        self.stats.records += 1;
        Ok(lsn)
    }

    /// Queues, for each subscriber of `key`, what the application publishes
    /// for the facts just recorded.
    fn publish(&mut self, key: &[u8], position: Position) {
        if self.subs.get(key).is_none()
            && self.mem_subs.get(key).is_none()
            && !self.jobs.has_key(key)
        {
            return;
        }
        let facts = std::mem::take(&mut self.facts);
        for fact in &facts {
            self.body.clear();
            if self.core.app.publish(fact, &mut self.body) {
                let body = Bytes::copy_from_slice(&self.body);
                self.push_to_subscribers(key, position, body);
            }
        }
        self.facts = facts;
    }

    /// Queues `body` for every subscriber of `key`, and parks it for every
    /// subscription to `key` that is catching up. Who gets it is settled
    /// here, at the moment it is produced. A subscriber there is no room for
    /// is told it lagged and removed.
    fn push_to_subscribers(&mut self, key: &[u8], position: Position, body: Bytes) {
        let gate = self.gate();
        if self.jobs.has_key(key) {
            let mut over = std::mem::take(&mut self.over);
            self.jobs.park(
                key,
                gate,
                position,
                &body,
                self.cfg.max_parked,
                self.cfg.max_parked_bytes,
                &mut over,
            );
            for id in over.drain(..) {
                self.lag_catch_up(id);
            }
            self.over = over;
        }
        // Each subscription's items wait at the point it was made at.
        for at in [Point::Durable, Point::Settled] {
            let subs = match at {
                Point::Durable => &self.subs,
                Point::Settled => &self.mem_subs,
            };
            let Some(sub) = subs.get(key) else {
                continue;
            };
            let topic = sub.key.clone();
            for (token, _) in &sub.tokens {
                if self.pushes >= self.cfg.max_pushes {
                    self.lagging.push(token.clone());
                    continue;
                }
                self.pushes += 1;
                self.stats.pushes += 1;
                let seq = self.seq;
                self.seq += 1;
                let queue = match at {
                    Point::Settled => &mut self.at_settled,
                    Point::Durable => &mut self.at_durable,
                };
                queue.push_back(Held {
                    gate,
                    seq,
                    class: Class::Push,
                    token: token.clone(),
                    outcome: Outcome::Push {
                        key: topic.clone(),
                        position,
                        body: body.clone(),
                    },
                });
            }
            while let Some(token) = self.lagging.pop() {
                if self.subs_at(at).remove(key, &token) {
                    self.stats.lagged += 1;
                    self.push_held(
                        at,
                        gate,
                        Class::Notice,
                        token,
                        Outcome::Lagged {
                            key: topic.clone(),
                            position,
                        },
                    );
                }
            }
        }
    }

    fn is_subscribed(&self, token: &T, key: &[u8]) -> bool {
        self.point_of_subscription(token, key).is_some()
    }

    /// A catch-up that more was published for than could be parked lags:
    /// at once if no follower has a part of it, or once its follower has
    /// stopped.
    fn lag_catch_up(&mut self, id: u64) {
        let Some(job) = self.jobs.get_mut(id) else {
            return;
        };
        if job.running {
            job.halt();
        } else {
            self.end_catch_up(id, CaughtUp::Stopped);
        }
    }

    /// Ends a catch-up no follower has a part of, and tells its subscriber
    /// what it has to hear: nothing if it has gone, `Lagged` if it fell
    /// behind or its history is gone, and `Unsubscribed` for each
    /// unsubscribe that waited (D276, D277).
    fn end_catch_up(&mut self, id: u64, how: CaughtUp) {
        let at = self.point_of_job(id);
        let Some(job) = self.remove_job(id) else {
            return;
        };
        let gate = self.gate();
        let released = how == CaughtUp::Released;
        if !job.dropped && (job.lagged || (released && job.unsubscribes == 0)) {
            // Nothing published after the position was sent. For a history
            // that is gone, it is the first position the log holds (D48).
            let lsn = if released {
                job.sent.max(self.log.first())
            } else {
                job.sent
            };
            self.stats.lagged += 1;
            let partition = self.cfg.partition;
            self.push_held(
                at,
                gate,
                Class::Notice,
                job.token.clone(),
                Outcome::Lagged {
                    key: job.key.clone(),
                    position: Position { partition, lsn },
                },
            );
        }
        // Counted in `waiting` when they came.
        for _ in 0..job.unsubscribes {
            self.push_held(
                at,
                gate,
                Class::Request,
                job.token.clone(),
                Outcome::Unsubscribed,
            );
        }
    }

    /// Joins a catch-up that has read its history onto the live items: what
    /// was parked for it goes out first, in order, and from here on it is a
    /// subscriber like any other. With no room for what was parked, it
    /// lags instead.
    fn splice(&mut self, id: u64) {
        let at = self.point_of_job(id);
        let Some(job) = self.remove_job(id) else {
            return;
        };
        if self.pushes + job.parked.len() > self.cfg.max_pushes {
            self.stats.lagged += 1;
            let (gate, partition) = (self.gate(), self.cfg.partition);
            self.push_held(
                at,
                gate,
                Class::Notice,
                job.token,
                Outcome::Lagged {
                    key: job.key,
                    position: Position {
                        partition,
                        lsn: job.sent,
                    },
                },
            );
            return;
        }
        for parked in job.parked {
            self.pushes += 1;
            self.stats.pushes += 1;
            self.push_held(
                at,
                parked.gate,
                Class::Push,
                job.token.clone(),
                Outcome::Push {
                    key: job.key.clone(),
                    position: parked.position,
                    body: parked.body,
                },
            );
        }
        self.subs_at(at).add(&job.key, job.token, job.gate);
    }

    fn keep_for_hooks(&mut self, lsn: Lsn, key: &[u8]) {
        if H::AFTER_COMMIT {
            let facts = std::mem::take(&mut self.facts);
            self.commits.push_back(Commit {
                lsn,
                key: key.to_vec(),
                facts,
            });
        }
    }

    fn run_after_commit(&mut self) {
        while self.commits.front().is_some_and(|c| c.lsn <= self.durable) {
            if let Some(c) = self.commits.pop_front() {
                self.hooks.after_commit(c.lsn, &c.key, &c.facts);
            }
        }
    }

    /// Fires up to `budget` of the timers that are due, as far as the batch
    /// being built has room, and returns how many it fired. Each one writes a
    /// record, so that it does not fire again after a restart.
    ///
    /// A tick fires due timers into the batch being built, and again into
    /// the new batch begun as soon as that one goes to the log; a change of
    /// the group's members fires them into the batch begun after its group
    /// record. A new batch is empty, so a due timer's record always fits
    /// there, as a record with no facts and no key if need be (the floor at
    /// open sees to that). So commands never hold a due timer back beyond the
    /// append in flight: it waits for that append, and for one more for each
    /// new batch that the due timers ahead of it fill. Of a run of due timers
    /// none of whose records fits beside the one before it, the k-th waits
    /// at most k appends if one was in flight when they fell due, and at most
    /// k - 1 if none was. Beyond that it waits only while more than
    /// `timer_burst` timers are due on one tick, while the batch is held back
    /// for more commands (D419), or while a change of members is pending,
    /// whose batch set aside and group record go first.
    fn fire_timers(&mut self, budget: usize) -> usize {
        let mut fired = 0;
        while fired < budget && self.batch_has_room() {
            let Some(timer) = self.core.timers.peek_due(self.now).cloned() else {
                break;
            };
            self.facts.clear();
            self.reply.clear();
            if let Some(command) = self.core.app.on_timer(&self.core.state, &timer) {
                let ctx = DecideCtx::new(
                    self.now,
                    self.cfg.partition,
                    self.assigned.next(),
                    &timer.key,
                    b"",
                    b"",
                );
                let decided =
                    self.core
                        .app
                        .decide(&self.core.state, &command, &ctx, &mut self.facts);
                if decided.is_err() {
                    self.facts.clear();
                }
            }
            // The key the record is written with, which the after-commit
            // hook and the subscribers are shown.
            let mut key = &timer.key[..];
            let lsn = match self.write_record(key, None, Some(timer.id)) {
                Ok(lsn) => lsn,
                Err((Cause::Record, _)) => {
                    // What the timer led to can never be written, on this
                    // tick or a later one: its record is longer than the log
                    // takes in one append. The timer is recorded as
                    // fired with nothing else, without its key only if that
                    // record can never be written with it, and counted as
                    // dropped once that record is written. If there is no
                    // room for it, the loop stops and the timer is tried
                    // again, from the start, in the next batch.
                    self.facts.clear();
                    let bare = match self.write_record(key, None, Some(timer.id)) {
                        Err((Cause::Record, _)) => {
                            key = b"";
                            self.write_record(key, None, Some(timer.id))
                        }
                        written => written,
                    };
                    match bare {
                        Ok(lsn) => {
                            self.stats.timers_dropped += 1;
                            lsn
                        }
                        Err(_) => break,
                    }
                }
                // No room in this batch, and it leads the next, or no
                // position left for any record.
                Err((Cause::Room, _)) => break,
            };
            self.stats.timers_fired += 1;
            let position = Position {
                partition: self.cfg.partition,
                lsn,
            };
            self.publish(key, position);
            self.keep_for_hooks(lsn, key);
            fired += 1;
        }
        fired
    }

    /// Stops the engine after a storage error.
    ///
    /// The state holds facts that may not be in the log, so nothing decided
    /// on it can be released. Everything still waiting is refused, every
    /// subscriber is told, and from here on every message is refused.
    fn stop(&mut self, reason: String) {
        self.stop_as(Refusal::new(RefusalCode::Stopped, reason));
    }

    /// Stops the engine after its log failed `e`: a step-down if the log's
    /// replica is no longer the primary, a stop otherwise.
    fn failed(&mut self, e: LogError) {
        match e {
            LogError::SteppedDown { leader, .. } => self.step_down(leader),
            e => self.stop(e.to_string()),
        }
    }

    /// Stops the engine, refusing everything that rests on records that are
    /// not durable with `refusal`.
    fn stop_as(&mut self, refusal: Refusal) {
        if self.stopped.is_some() {
            return;
        }
        let stopped = || refusal.clone();
        // What is ready reveals nothing past the point it waits for, and
        // comes out as it is.
        self.waiting = self.ready.len();
        self.pushes = 0;
        // Each queue against its own point. What waits at the settled point
        // and has reached it is released as it is: the records it rests on
        // are in memory, and its release says so.
        for at in [Point::Settled, Point::Durable] {
            let point = self.point(at);
            let held = match at {
                Point::Settled => std::mem::take(&mut self.at_settled),
                Point::Durable => std::mem::take(&mut self.at_durable),
            };
            // The token and gate of a `Subscribed` just turned into a refusal.
            let mut unplaced: Option<(T, Lsn)> = None;
            for mut h in held {
                let before = unplaced.take();
                if h.gate > point {
                    let gate = h.gate;
                    // A refusal promises nothing about records.
                    h.gate = Lsn::ZERO;
                    h.outcome = match h.outcome {
                        // An item that rests on facts that may be lost is not
                        // sent. Its subscriber is told below that it is over.
                        Outcome::Push { .. } => continue,
                        // A resume from a position the log no longer holds is
                        // held as its `Subscribed` and, right after it, its
                        // `Lagged` (D48). Refused, it was never in place, and
                        // its subscriber is told nothing more.
                        Outcome::Lagged { .. }
                            if before
                                .as_ref()
                                .is_some_and(|(token, g)| *token == h.token && *g == gate) =>
                        {
                            continue;
                        }
                        // A notice stays a notice: its subscriber has no request
                        // waiting, and must not be sent an answer.
                        Outcome::Lagged { key, .. } | Outcome::Ended { key, .. } => {
                            Outcome::Ended {
                                key,
                                refusal: stopped(),
                            }
                        }
                        Outcome::Subscribed { .. } => {
                            unplaced = Some((h.token.clone(), gate));
                            Outcome::Refused(stopped())
                        }
                        // Every request still gets its one answer. A refusal
                        // held for the records it rests on says what they came
                        // to, and they may be lost: it is told only the stop.
                        _ => Outcome::Refused(stopped()),
                    };
                }
                match h.class {
                    Class::Request | Class::CatchUp(_) => self.waiting += 1,
                    Class::Push => self.pushes += 1,
                    Class::Notice => {}
                }
                match at {
                    Point::Settled => self.at_settled.push_back(h),
                    Point::Durable => self.at_durable.push_back(h),
                }
            }
        }
        // A subscription whose `Subscribed` was just turned into a refusal
        // was never in place as far as its subscriber knows, so it gets no
        // notice. Every other subscriber is told once, at its own point.
        for at in [Point::Settled, Point::Durable] {
            let point = self.point(at);
            for (key, token, gate) in self.subs_at(at).drain() {
                if gate > point {
                    continue;
                }
                self.push_held(
                    at,
                    Lsn::ZERO,
                    Class::Notice,
                    token,
                    Outcome::Ended {
                        key,
                        refusal: stopped(),
                    },
                );
            }
        }
        // So is every subscriber catching up, unless it has asked to
        // unsubscribe, which is answered instead.
        for id in self.jobs.ids() {
            let at = self.point_of_job(id);
            let Some(job) = self.remove_job(id) else {
                continue;
            };
            job.halt();
            for _ in 0..job.unsubscribes {
                self.waiting += 1;
                self.push_held(
                    at,
                    Lsn::ZERO,
                    Class::Request,
                    job.token.clone(),
                    Outcome::Unsubscribed,
                );
            }
            if job.dropped || job.unsubscribes > 0 || (!job.started && job.gate > self.point(at)) {
                continue;
            }
            self.push_held(
                at,
                Lsn::ZERO,
                Class::Notice,
                job.token,
                Outcome::Ended {
                    key: job.key,
                    refusal: stopped(),
                },
            );
        }
        self.starting.clear();
        self.building.clear();
        self.flying = None;
        self.change = None;
        self.gather.end();
        self.commits.clear();
        self.stopped = Some(refusal);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::record::GROUP_BODY_MAX;
    use zr_testkit::MemLog;
    use zr_testkit::ledger::{Command, Ledger};

    type E = Engine<Ledger, u64, ()>;

    /// An engine on an empty log that takes `max` bytes in one append, on a
    /// replication group's log if `group` is on.
    fn engine(max: usize, group: bool) -> Result<E, EngineError> {
        let cfg = EngineConfig::default();
        let core = Core::new(Arc::new(Ledger), 0, cfg.idem_entries, cfg.idem_bytes);
        Engine::from_core_in(core, (), Box::new(MemLog::with_max_batch(max)), cfg, group)
    }

    /// The bytes a log must take that an engine opened on it refuses, if it
    /// refuses it, and the record that needs them.
    fn refused(max: usize, group: bool) -> Option<(usize, usize, &'static str)> {
        match engine(max, group) {
            Ok(_) => None,
            Err(EngineError::LogTooSmall {
                takes,
                needs,
                record,
            }) => Some((takes, needs, record)),
            Err(other) => panic!("refused for another reason: {other}"),
        }
    }

    #[test]
    fn every_log_takes_a_timers_record_with_no_facts_and_no_key() {
        let timer = "a timer's record with no facts and no key";
        assert_eq!(refused(27, false), Some((27, 28, timer)));
        assert_eq!(refused(28, false), None);
        assert_eq!(refused(27, true), Some((27, 28, timer)));
    }

    #[test]
    fn a_groups_log_takes_the_longest_group_record() {
        assert_eq!(GROUP_RECORD_MAX + 4, 6_052);
        let group = "the longest group record";
        assert_eq!(refused(6_051, true), Some((6_051, 6_052, group)));
        assert_eq!(
            refused(6_051, false),
            None,
            "a log not a group's may take less"
        );
        let mut e = engine(6_052, true).expect("a group's log of 6,052 bytes opens");
        assert_eq!(e.change(&[7; GROUP_BODY_MAX]), Ok(Lsn(1)));
        let why = refused(6_051, true).map(|(takes, needs, record)| {
            EngineError::LogTooSmall {
                takes,
                needs,
                record,
            }
            .to_string()
        });
        assert_eq!(
            why.as_deref(),
            Some(
                "the log takes at most 6051 bytes in one append, and the longest group record \
                 takes 6052 with its frame"
            )
        );
    }

    /// Ticks until the engine is idle, and returns how many outcomes came out.
    fn settle(e: &mut E) -> usize {
        let mut out = 0;
        for _ in 0..100 {
            e.tick();
            while e.next_outcome().is_some() {
                out += 1;
            }
            if e.is_idle() {
                break;
            }
        }
        out
    }

    #[test]
    fn the_fact_buffer_keeps_no_more_than_its_bound_after_a_large_fact() {
        let mut e = engine(64 << 20, false).unwrap();
        e.command(1, &Caller::key(b"a"), None, Command::Deposit(5));
        assert_eq!(settle(&mut e), 1);
        let kept = e.encoded.capacity();
        assert!(kept > 0 && kept <= ENCODED_KEEP, "{kept}");

        // A fact over the bound is written, and the buffer lets its room go.
        e.command(2, &Caller::key(b"a"), None, Command::Pad(ENCODED_KEEP + 1));
        assert_eq!(settle(&mut e), 1);
        assert_eq!(e.assigned(), Lsn(2), "the large fact was written");
        assert!(e.encoded.capacity() <= ENCODED_KEEP);

        // One at the bound keeps it.
        e.command(3, &Caller::key(b"a"), None, Command::Pad(ENCODED_KEEP - 1));
        assert_eq!(settle(&mut e), 1);
        assert_eq!(e.assigned(), Lsn(3));
        assert_eq!(e.encoded.capacity(), ENCODED_KEEP);
    }

    #[test]
    fn a_fact_too_large_for_the_log_is_never_copied_into_the_record() {
        let mut e = engine(1 << 20, false).unwrap();
        e.command(1, &Caller::key(b"a"), None, Command::Deposit(5));
        assert_eq!(settle(&mut e), 1);
        // The batch buffer has room for a record's head, and none for a
        // byte of the fact beside it: a copy of the fact would grow it.
        let room = e.building.capacity();
        assert!(room > 0 && room < 1 << 10, "{room}");

        // The fact is four times what one append takes. It is refused, and
        // the record begun for it is taken out of the batch again.
        e.command(2, &Caller::key(b"a"), None, Command::Pad(4 << 20));
        let (token, outcome) = e.next_outcome().expect("the command is answered at once");
        assert_eq!(token, 2);
        let refusal = outcome.refusal().expect("the command is refused");
        assert_eq!(refusal.code, RefusalCode::TooLarge, "{refusal:?}");
        assert!(e.building.is_empty());
        assert_eq!(e.building.byte_len(), 0);
        assert_eq!(
            e.building.capacity(),
            room,
            "no byte of the fact went into the batch buffer"
        );
        assert!(e.encoded.capacity() <= ENCODED_KEEP);
        assert_eq!(e.assigned(), Lsn(1));

        e.command(3, &Caller::key(b"a"), None, Command::Deposit(5));
        assert_eq!(settle(&mut e), 1);
        assert_eq!(e.assigned(), Lsn(2));
    }

    #[test]
    fn a_bare_record_takes_what_the_key_check_counts_beside_the_key() {
        let mut bare = Vec::new();
        RecordWriter::begin(&mut bare, Timestamp(0), None, None, b"", b"").finish();
        assert_eq!(bare.len() + 4, BARE_RECORD);
    }

    /// A key that makes its record longer than one append is refused before
    /// a byte of it is copied: the batch buffer has the same room after.
    #[test]
    fn a_key_too_long_for_the_log_is_refused_before_it_is_copied() {
        let mut e = engine(1 << 20, false).unwrap();
        e.command(1, &Caller::key(b"a"), None, Command::Deposit(5));
        assert_eq!(settle(&mut e), 1);
        let room = e.building.capacity();
        assert!(room > 0 && room < 1 << 10, "{room}");

        let key = vec![b'k'; 1 << 20];
        e.command(2, &Caller::key(&key), None, Command::Deposit(5));
        let (token, outcome) = e.next_outcome().expect("the command is answered at once");
        assert_eq!(token, 2);
        let refusal = outcome.refusal().expect("the command is refused");
        assert_eq!(refusal.code, RefusalCode::TooLarge, "{refusal:?}");
        assert!(e.building.is_empty());
        assert_eq!(
            e.building.capacity(),
            room,
            "no byte of the key went into the batch buffer"
        );
        assert_eq!(e.assigned(), Lsn(1));
    }

    /// An application whose reply to the command `n` is `n` bytes long, and
    /// whose every command leaves one fact of eight bytes.
    struct Loud;

    impl App for Loud {
        type Command = usize;
        type Query = ();
        type Fact = u64;
        type Reply = usize;
        type Answer = ();
        type Rejection = ();
        type State = ();

        fn init(&self, _partition: PartitionId) {}

        fn decide(
            &self,
            _state: &(),
            n: &usize,
            _ctx: &DecideCtx<'_>,
            facts: &mut Vec<u64>,
        ) -> Result<usize, ()> {
            facts.push(1);
            Ok(*n)
        }

        fn apply(&self, _state: &mut (), _fact: &u64, _ctx: &mut zr_core::ApplyCtx<'_>) {}

        fn query(&self, _state: &(), _query: &(), _ctx: &QueryCtx<'_>) {}

        fn encode_fact(&self, fact: &u64, out: &mut Vec<u8>) {
            out.extend_from_slice(&fact.to_le_bytes());
        }

        fn decode_fact(&self, bytes: &[u8]) -> Result<u64, zr_core::CodecError> {
            bytes
                .try_into()
                .map(u64::from_le_bytes)
                .map_err(|_| zr_core::CodecError::new("not eight bytes"))
        }

        fn encode_reply(&self, n: &usize, out: &mut Vec<u8>) {
            out.resize(out.len() + n, b'r');
        }

        fn decode_reply(&self, bytes: &[u8]) -> Result<usize, zr_core::CodecError> {
            Ok(bytes.len())
        }
    }

    /// A reply that makes its record longer than one append is written into
    /// the batch being built before the record is refused; the record is
    /// taken out, and the batch buffer keeps no more room than one append.
    #[test]
    fn a_reply_too_long_for_the_log_leaves_the_batch_buffer_no_more_than_one_append() {
        let cfg = EngineConfig::default();
        let core = Core::new(Arc::new(Loud), 0, cfg.idem_entries, cfg.idem_bytes);
        let log = Box::new(MemLog::with_max_batch(1 << 20));
        let mut e: Engine<Loud, u64, ()> = Engine::from_core_in(core, (), log, cfg, false).unwrap();
        // A reply goes into the record of a command with an idempotency key.
        e.command(1, &Caller::key(b"a"), Some(IdemKey(1)), 8);
        let one: Vec<Vec<u8>> = e.building.iter().map(<[u8]>::to_vec).collect();
        assert_eq!(
            one.len(),
            1,
            "the first record waits in the batch being built"
        );

        // The reply is four times what one append takes.
        e.command(2, &Caller::key(b"a"), Some(IdemKey(2)), 4 << 20);
        let after: Vec<Vec<u8>> = e.building.iter().map(<[u8]>::to_vec).collect();
        assert_eq!(after, one, "the batch being built is as it was");
        let room = e.building.capacity();
        assert!(
            room <= 1 << 20,
            "the batch buffer keeps {room} bytes of room, more than one append"
        );

        let mut codes = Vec::new();
        for _ in 0..100 {
            e.tick();
            while let Some((token, outcome)) = e.next_outcome() {
                codes.push((token, outcome.refusal().map(|r| r.code)));
            }
            if e.is_idle() {
                break;
            }
        }
        codes.sort_by_key(|(token, _)| *token);
        assert_eq!(codes, vec![(1, None), (2, Some(RefusalCode::TooLarge))]);
        assert_eq!(e.assigned(), Lsn(1));
    }

    /// The records in the batch being built, how many there are, and their
    /// bytes.
    fn building(e: &E) -> (Vec<Vec<u8>>, usize, usize) {
        let records = e.building.iter().map(<[u8]>::to_vec).collect();
        (records, e.building.len(), e.building.byte_len())
    }

    /// An engine on an empty log that takes 1 MiB in one append, whose
    /// batches hold two records at most.
    fn two_a_batch() -> E {
        let cfg = EngineConfig {
            max_batch_records: 2,
            ..EngineConfig::default()
        };
        let core = Core::new(Arc::new(Ledger), 0, cfg.idem_entries, cfg.idem_bytes);
        let log = Box::new(MemLog::with_max_batch(1 << 20));
        Engine::from_core_in(core, (), log, cfg, false).unwrap()
    }

    /// Ticks until the engine is idle, and returns each outcome's token and
    /// the code of its refusal, if it is one, in the order of the tokens.
    fn codes(e: &mut E) -> Vec<(u64, Option<RefusalCode>)> {
        let mut codes = Vec::new();
        for _ in 0..100 {
            e.tick();
            while let Some((token, outcome)) = e.next_outcome() {
                codes.push((token, outcome.refusal().map(|r| r.code)));
            }
            if e.is_idle() {
                break;
            }
        }
        codes.sort_by_key(|(token, _)| *token);
        codes
    }

    /// A record refused part-way, its fact too large for the log once its
    /// head is written, leaves the batch being built as it was: the same
    /// records, as many, and the same bytes.
    #[test]
    fn a_record_refused_part_way_leaves_the_batch_being_built_as_it_was() {
        let mut e = two_a_batch();
        e.command(1, &Caller::key(b"a"), None, Command::Deposit(5));
        let one = building(&e);
        assert_eq!(one.1, 1, "the first record waits in the batch being built");
        // The fact is four times what one append takes.
        e.command(2, &Caller::key(b"b"), None, Command::Pad(4 << 20));
        assert_eq!(building(&e), one);
        assert_eq!(
            codes(&mut e),
            vec![(1, None), (2, Some(RefusalCode::TooLarge))]
        );
        assert_eq!(e.assigned(), Lsn(1));
    }

    /// A record refused once it is written whole, the batch being built
    /// holding as many records as it may, leaves that batch as it was.
    #[test]
    fn a_record_refused_for_want_of_room_leaves_the_batch_being_built_as_it_was() {
        let mut e = two_a_batch();
        e.command(1, &Caller::key(b"a"), None, Command::Deposit(5));
        e.command(2, &Caller::key(b"a"), None, Command::Deposit(6));
        let two = building(&e);
        assert_eq!(two.1, 2, "both records wait in the batch being built");
        e.command(3, &Caller::key(b"c"), None, Command::Deposit(7));
        assert_eq!(building(&e), two);
        assert_eq!(
            codes(&mut e),
            vec![(1, None), (2, None), (3, Some(RefusalCode::Overloaded))]
        );
        assert_eq!(e.assigned(), Lsn(2));
    }
}
