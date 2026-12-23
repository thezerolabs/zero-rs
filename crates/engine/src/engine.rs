//! The partition state machine.

use std::any::Any;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::hash::Hash;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bytes::Bytes;
use zr_base::{CachePadded, NamespaceId};
use zr_cluster::{FenceEpochError, ReadOnlyFence};
use zr_core::record::{
    GROUP_RECORD_MAX, RecordView, RecordWriter, SYSTEM_KIND_READ_ONLY_FENCE,
    encode_read_only_fence_key, put_group_record, put_system_record, put_var,
};
use zr_core::{
    Admit, App, CodecCtx, DecideCtx, DecodeOutcome, Fact, Follow, Hooks, IdemKey, Log, LogError,
    LogReader, Lsn, Mark, Next, PartitionId, PartitionRule, Place, Position, Promise, Publish,
    PublishBuf, QueryCtx, ReadSet, Records, Refusal, RefusalCode, Release, Run, RunKind, StateRead,
    StateVersion, SubscriptionEnd, TableId, TableSpec, Timer, TimerPlan, Timestamp, limits,
};
use zr_io::Dir;
use zr_state::TimerBudgetConfig;
use zr_wal::{CausalEnvelope, decode_enveloped_record, has_envelope_magic};

use crate::catchup::{
    CHECK_BIT, CatchUp, CaughtUp, EndAt, Job, Jobs, MAX_PASSES, Part, SPLICE_MAX,
    same_placement_key,
};
use crate::error::EngineError;
use crate::gather::Gather;
use crate::idem::Place as IdemPlace;
use crate::load::{HINT, LoadJob, Residency, Shape};
use crate::observer::{
    AppFactDecryptor, BoundObserverProducer, CausalCommand, CommandMeta, EnvelopeHistory,
    ObserverEvent, ObserverSender, PayloadDecryptor, RawCommittedRecord, WalObserver,
    build_committed_delta, is_live_observable_record,
};
use crate::park::{NONE, Park, Request};
use crate::part::{Breach, Breaches, Core, Stamps, TimerOp, Writing};
use crate::subs::Subs;
use crate::system::{SYSTEM_ENTRIES_MAX, SystemApplied};
use crate::table::{
    Holding, Look, MISSES_MAX, Misses, Overlay, Reads, Sizes, Table, Writes, reserved,
};
use crate::timers::{TimerLimitError, TimerLimits};

/// The largest record the record format can frame: a fact's length and a
/// record's fact count are written in four bytes of seven bits each.
const FORMAT_LIMIT: usize = (1 << 28) - 1;

/// The most room the buffer each fact is encoded into keeps from one record
/// to the next, and the buffer each reply is encoded into from one command
/// to the next: 1 MiB. A fact or a reply larger than that is rare, and the
/// buffer gives back the room over this bound after it, so one large fact or
/// reply does not hold its room twice, in this buffer and in the record's,
/// until the engine stops. The buffer keeps the bound's room, so a run of
/// facts or replies near the bound finds its room and allocates nothing.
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
    /// For an application with tables: the bytes of the engine's table, its
    /// entries and the ring that holds their keys and values, reserved and
    /// touched at start.
    pub state_table_bytes: usize,
    /// For an application with tables: the most bytes of the table's
    /// entries written above the newest version of the store, which the
    /// table cannot give back until the store holds them. Past this less one
    /// record's room, new commands are refused as overloaded, naming it.
    pub pin_bytes: usize,
    /// For an application with tables: the most range deletions held until
    /// the store holds them.
    pub range_slots: usize,
    /// For an application with tables: the most requests set aside for data
    /// not in memory. Past this a new one is refused as overloaded.
    pub parked_commands_max: usize,
    /// The most requests set aside for one tenant.
    pub parked_per_tenant: usize,
    /// The most bytes held by requests set aside and the loads they hold.
    pub parked_commands_bytes: usize,
    /// The loads the engine keeps, made at start: asked of the store and
    /// not back, or held for a request set aside until it runs. A new
    /// request that would need more than are free is refused as overloaded,
    /// naming it; one set aside already waits for them.
    pub loads_max: usize,
    /// How long a request set aside waits for its loads, in milliseconds,
    /// before it is refused as overloaded.
    pub load_wait_ms: u32,
    /// For an application with tables: how long a timer waits, in
    /// milliseconds, before it fires again after its command was dropped at
    /// a bound or after its runs missed.
    pub timer_retry_ms: u32,
    /// Combined capacity target, in bytes, for the partition's four reusable
    /// byte buffers (`building`, `encoded`, `reply` and `body`). Once
    /// `buffer_shrink_turns` consecutive flushed records have needed no more
    /// than this together, the buffers shrink so their combined capacity is at
    /// most this bound.
    pub buffer_keep_bytes: usize,
    /// Consecutive flushed records whose combined batch buffer use stays at or
    /// below `buffer_keep_bytes` before oversized reusable buffers give back
    /// excess capacity. Zero disables periodic shrinking.
    pub buffer_shrink_turns: usize,
    /// The most subscriptions held for one routing key, those catching up from
    /// the log included. A new subscription past this is refused as overloaded
    /// and counted in [`EngineStats::key_subscription_refusals`].
    pub max_subscriptions_per_key: usize,
    /// The most durable timers held by this partition at once. A command that
    /// would add a timer past this is refused as overloaded before anything is
    /// written to the log. Replacing an existing timer identifier does not
    /// increase the count. That holds for the timers
    /// [`App::apply_timers`] declares; one that `apply` sets without
    /// declaring it is met only as `apply` runs, and for an application
    /// without tables a breach then stops the partition
    /// ([`Engine::is_poisoned`]).
    pub max_timers: usize,
    /// The most bytes one durable timer may hold: its routing key and payload
    /// together (`key.len() + payload.len()`). A command that would set a
    /// timer past this is refused as too large before anything is written to
    /// the log, for a timer declared as for [`EngineConfig::max_timers`].
    pub max_timer_bytes: usize,
    /// Maximum age, in committed records, of legacy idempotency entries
    /// (remembered from version-1 records or version-2 snapshots) while
    /// [`EngineConfig::idem_scope`] is enabled. A legacy entry recorded at
    /// `entry_lsn` expires once the partition reaches `applied` with
    /// `applied - entry_lsn >= max`, so pre-scope keys do not answer every
    /// caller indefinitely after scoping is turned on. Age is measured in log
    /// positions rather than wall-clock time so live execution, replay,
    /// snapshots, and backups agree deterministically. `Some(0)` expires all
    /// legacy entries immediately when scoping is on; `None` retains them
    /// until normal `idem_entries` or `idem_bytes` eviction. Ignored while
    /// `idem_scope` is false. Defaults to `Some(65_536)`.
    pub idem_legacy_max_records: Option<u64>,
    /// Partition rule governing how [`App::publish`] topic placement keys are
    /// extracted and checked byte for byte against each command's routing key.
    /// Defaults to [`PartitionRule::WholeKey`].
    pub partition_rule: PartitionRule,
    /// Per-tick CPU microsecond and timer-count budget applied when firing due
    /// timers via [`Engine::tick_with_timer_clock`] (default `200` µs/tick).
    pub timer_budget: TimerBudgetConfig,
}

impl EngineConfig {
    /// The active maximum age in committed records for legacy idempotency
    /// entries: [`EngineConfig::idem_legacy_max_records`] while
    /// [`EngineConfig::idem_scope`] is enabled, and `None` otherwise.
    pub fn effective_idem_legacy_max_records(&self) -> Option<u64> {
        if self.idem_scope {
            self.idem_legacy_max_records
        } else {
            None
        }
    }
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
            state_table_bytes: 256 << 20,
            pin_bytes: 128 << 20,
            range_slots: 1024,
            parked_commands_max: 4096,
            parked_per_tenant: 1024,
            parked_commands_bytes: 64 << 20,
            loads_max: 1024,
            load_wait_ms: 2000,
            timer_retry_ms: 10,
            buffer_keep_bytes: 256 << 10,
            buffer_shrink_turns: 1_024,
            max_subscriptions_per_key: 65_536,
            max_timers: 65_536,
            max_timer_bytes: 64 << 10,
            idem_legacy_max_records: Some(65_536),
            partition_rule: PartitionRule::WholeKey,
            timer_budget: TimerBudgetConfig::default(),
        }
    }
}

/// Who a message is from and which key it is for.
///
/// Built outside this crate with [`Caller::new`] or [`Caller::key`], so that a
/// field added later is not a breaking change.
///
/// ```
/// use zero_rs_engine::Caller;
///
/// let caller = Caller::new(b"acct", b"alice", b"acme");
/// assert_eq!(caller.tenant, b"acme");
/// ```
///
/// ```compile_fail,E0639
/// use zero_rs_engine::Caller;
///
/// let _ = Caller {
///     key: b"acct",
///     principal: b"alice",
///     tenant: b"acme",
/// };
/// ```
#[derive(Copy, Clone, Debug, Default)]
#[non_exhaustive]
pub struct Caller<'a> {
    /// The routing key.
    pub key: &'a [u8],
    /// Who sent it. Empty when unknown.
    pub principal: &'a [u8],
    /// The tenant. Empty when unknown.
    pub tenant: &'a [u8],
}

impl<'a> Caller<'a> {
    /// A caller with its routing key, principal and tenant.
    pub fn new(key: &'a [u8], principal: &'a [u8], tenant: &'a [u8]) -> Caller<'a> {
        Caller {
            key,
            principal,
            tenant,
        }
    }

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
///
/// Later releases may add variants, so matches outside this crate require a
/// wildcard arm:
///
/// ```
/// use zero_rs_engine::Outcome;
/// use zr_core::App;
///
/// fn is_signalled<A: App>(outcome: &Outcome<A>) -> bool {
///     match outcome {
///         Outcome::Signalled => true,
///         _ => false,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use zero_rs_engine::Outcome;
/// use zr_core::App;
///
/// fn tag<A: App>(outcome: &Outcome<A>) -> u8 {
///     match outcome {
///         Outcome::Accepted { .. } => 1,
///         Outcome::Rejected(_) => 2,
///         Outcome::Answer { .. } => 3,
///         Outcome::Signalled => 4,
///         Outcome::Subscribed { .. } => 5,
///         Outcome::Unsubscribed => 6,
///         Outcome::Push { .. } => 7,
///         Outcome::Lagged { .. } => 8,
///         Outcome::Ended { .. } => 9,
///         Outcome::Durable { .. } => 10,
///         Outcome::Boundaries(_) => 11,
///         Outcome::ReplyErased { .. } => 12,
///         Outcome::Refused(_) => 13,
///     }
/// }
/// ```
#[non_exhaustive]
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
    /// this mark follows as [`Outcome::Push`], for the same token.
    Subscribed {
        /// The mark the subscription starts after, with its run token when the
        /// engine carries one.
        mark: Mark,
    },
    /// The subscription has ended at the subscriber's request.
    Unsubscribed,
    /// One item for a subscriber.
    Push {
        /// The key it was published for.
        key: Bytes,
        /// The record position and fact index of the item, or
        /// [`Fact::WHOLE`](zr_core::Fact::WHOLE) for a signal.
        place: Place,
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
    /// `NotLeader`, because the log is damaged where the history of a
    /// subscription that resumed from a position is, which the refusal says
    /// with `Damaged` and the position of the damage, or because the
    /// application requested ending it from [`App::apply`]. Nothing more
    /// follows for it.
    ///
    /// Like `Lagged`, this can reach a subscriber whose `Subscribed` never
    /// did, if the partition stopped before that was durable. A notice for a
    /// subscription that is not known is to be ignored.
    Ended {
        /// The key subscribed to.
        key: Bytes,
        /// Why. Boxed so this rare notice never inflates [`Outcome`] for every
        /// command reply and push.
        refusal: Box<Refusal>,
    },
    /// The requested position is durable in `incarnation`.
    Durable {
        /// The incarnation named by the request.
        incarnation: u32,
        /// The durable position.
        position: Position,
    },
    /// Closed `(incarnation, boundary)` pairs after the incarnation asked for.
    Boundaries(Vec<(u32, Lsn)>),
    /// A repeated command whose original record committed at `position`, but
    /// whose stored reply was cryptographically erased after `position`. The
    /// command is not decided again.
    ReplyErased {
        /// Where the original command's record is in the log.
        position: Position,
    },
    /// The engine refused. The application never saw the message, or, for
    /// `Stopped`, the outcome is not known.
    Refused(Refusal),
}

impl<A: App> Outcome<A> {
    /// Whether this is the answer to a request.
    ///
    /// Every request gets exactly one answer: `Accepted`, `Rejected`,
    /// `Answer`, `Signalled`, `Subscribed`, `Unsubscribed`, `Durable`,
    /// `Boundaries`, `ReplyErased` or `Refused`. The rest are items and notices
    /// for a subscription that is already in place: any number of `Push`, then
    /// at most one `Lagged` or `Ended`.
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

    /// Folds this outcome into `follow`. For [`Outcome::Lagged`], returns
    /// [`Next::ResumeAfter`] if at least one push came since the last
    /// `Subscribed`, and [`Next::ReadState`] otherwise.
    pub fn follow(&self, follow: &mut Follow) -> Option<Next> {
        match self {
            Outcome::Subscribed { mark } => {
                follow.subscribed(*mark);
                None
            }
            Outcome::Push { place, .. } => {
                follow.push(*place);
                None
            }
            Outcome::Lagged { position, .. } => Some(follow.lagged(*position)),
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
            Outcome::Subscribed { mark } => {
                f.debug_struct("Subscribed").field("mark", mark).finish()
            }
            Outcome::Unsubscribed => f.write_str("Unsubscribed"),
            Outcome::Push { key, place, body } => f
                .debug_struct("Push")
                .field("key", key)
                .field("place", place)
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
            Outcome::Durable {
                incarnation,
                position,
            } => f
                .debug_struct("Durable")
                .field("incarnation", incarnation)
                .field("position", position)
                .finish(),
            Outcome::Boundaries(list) => f.debug_tuple("Boundaries").field(list).finish(),
            Outcome::ReplyErased { position } => f
                .debug_struct("ReplyErased")
                .field("position", position)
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
            (Subscribed { mark: m1 }, Subscribed { mark: m2 }) => m1 == m2,
            (
                Push {
                    key: k1,
                    place: p1,
                    body: b1,
                },
                Push {
                    key: k2,
                    place: p2,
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
            (
                Durable {
                    incarnation: i1,
                    position: p1,
                },
                Durable {
                    incarnation: i2,
                    position: p2,
                },
            ) => i1 == i2 && p1 == p2,
            (Boundaries(a), Boundaries(b)) => a == b,
            (ReplyErased { position: p1 }, ReplyErased { position: p2 }) => p1 == p2,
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
    /// Subscribers whose catch-up ended because the log was damaged or a
    /// record could not be decoded.
    pub catch_up_damaged: u64,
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
    /// Runs of `decide` or `query` that missed data the engine's table does
    /// not hold.
    pub misses: u64,
    /// Misses answered by the direct read of the store's tables in memory.
    pub direct_reads: u64,
    /// Loads asked of the store.
    pub loads: u64,
    /// Loads that came back read from a version below R, and were asked
    /// again.
    pub loads_dropped: u64,
    /// Requests refused at a bound of the tables: a bound of requests set
    /// aside, the room for one record, too many runs, or a load that did
    /// not come.
    pub table_refusals: u64,
    /// Entries the engine's table evicted.
    pub evicted: u64,
    /// Records refused because their facts named, or their `apply` wrote,
    /// more than one record may.
    pub limit_breaches: u64,
    /// Of those, the ones after which the engine was built again from a
    /// copy of the partition, its table cold: those outside the minute
    /// after an earlier one.
    pub limit_rebuilds: u64,
    /// Nanoseconds the partition has spent within a minute of a breach,
    /// while `apply` writes aside until it returns.
    pub window_nanos: u64,
    /// Commands of timers dropped at a bound or after their runs missed,
    /// each tried again after `timer_retry_ms`.
    pub timer_retries: u64,
    /// Timers whose commands were dropped 100 times in a row.
    pub timers_stuck: u64,
    /// Subscriptions refused because their routing key reached
    /// `max_subscriptions_per_key`.
    pub key_subscription_refusals: u64,
    /// Commands or fired timers refused because a timer exceeded `max_timers`
    /// or `max_timer_bytes`.
    pub timer_refusals: u64,
    /// Published items dropped because their topic's placement key did not
    /// match the command's placement key byte for byte (or was invalid under
    /// the partition's rule), including catch-up counts folded in by the
    /// driver.
    pub publish_topic_mismatches: u64,
    /// Requests set aside, now.
    pub parked: usize,
    /// Answers to requests not yet out, now: those waiting for the disk, and
    /// resumes waiting for a check of the log.
    pub waiting: usize,
    /// Subscriptions held, now, those catching up from the log included.
    pub subscriptions: usize,
    /// Commands remembered for idempotency, now.
    pub remembered: usize,
    /// Timers set, now.
    pub timers: usize,
    /// The configured limit on durable timers held by this partition.
    pub max_timers: usize,
    /// The configured limit on the combined key and payload bytes of one
    /// durable timer.
    pub max_timer_bytes: usize,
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
    /// An application-requested end notice whose subscription's `Subscribed`
    /// carried gate `Lsn`; suppressed on stop when that `Subscribed` was itself
    /// turned into a refusal.
    EndNotice(Lsn),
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
    /// one append, or declares a timer exceeding `max_timer_bytes`.
    Record,
    /// Its declared timers do not fit `max_timers` right now: a client sees
    /// `Overloaded`, while a due timer stays due and is retried later.
    TimerCount,
    /// There is no room for it: the batch being built is full, and a later
    /// batch may take it, or the log has no position left for any record.
    Room,
    /// Its `apply` broke a limit of one record: nothing of it was kept, and
    /// the engine waits for a copy of the partition's state.
    Limit,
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

/// Tracks peak per-batch usage of the engine's four reusable byte buffers
/// (`building`, `encoded`, `reply`, `body`) so excess capacity above
/// `buffer_keep_bytes` is reclaimed after `buffer_shrink_turns` consecutive
/// quiet records without shrinking any buffer below its peak during the quiet
/// window.
#[derive(Default)]
struct BufferTrim {
    quiet: usize,
    batch_encoded: usize,
    batch_reply: usize,
    batch_body: usize,
    win_building: usize,
    win_encoded: usize,
    win_reply: usize,
    win_body: usize,
}

impl BufferTrim {
    #[inline]
    fn note_encoded(&mut self, len: usize) {
        if len > self.batch_encoded {
            self.batch_encoded = len;
        }
    }

    #[inline]
    fn note_reply(&mut self, len: usize) {
        if len > self.batch_reply {
            self.batch_reply = len;
        }
    }

    #[inline]
    fn note_body(&mut self, len: usize) {
        if len > self.batch_body {
            self.batch_body = len;
        }
    }

    fn reset_batch(&mut self) {
        self.batch_encoded = 0;
        self.batch_reply = 0;
        self.batch_body = 0;
    }

    fn reset_window(&mut self) {
        self.quiet = 0;
        self.win_building = 0;
        self.win_encoded = 0;
        self.win_reply = 0;
        self.win_body = 0;
    }

    /// Advances the quiet window after flushing `records` records whose batch
    /// buffer held `batch_building` payload bytes. Returns target capacities
    /// `(building, encoded, reply, body)` whose sum is `keep` when the four
    /// buffers should shrink.
    fn on_flush(
        &mut self,
        records: usize,
        batch_building: usize,
        total_cap: usize,
        keep: usize,
        shrink_turns: usize,
    ) -> Option<(usize, usize, usize, usize)> {
        let be = self.batch_encoded;
        let br = self.batch_reply;
        let bb = self.batch_body;
        self.reset_batch();
        if shrink_turns == 0 || total_cap <= keep {
            self.reset_window();
            return None;
        }
        let used = batch_building
            .saturating_add(be)
            .saturating_add(br)
            .saturating_add(bb);
        if used > keep {
            self.reset_window();
            return None;
        }
        let wb = self.win_building.max(batch_building);
        let we = self.win_encoded.max(be);
        let wr = self.win_reply.max(br);
        let wy = self.win_body.max(bb);
        let win_sum = wb.saturating_add(we).saturating_add(wr).saturating_add(wy);
        if win_sum > keep {
            self.quiet = records;
            self.win_building = batch_building;
            self.win_encoded = be;
            self.win_reply = br;
            self.win_body = bb;
        } else {
            self.quiet = self.quiet.saturating_add(records);
            self.win_building = wb;
            self.win_encoded = we;
            self.win_reply = wr;
            self.win_body = wy;
        }
        if self.quiet < shrink_turns {
            return None;
        }
        let need = self.win_building + self.win_encoded + self.win_reply + self.win_body;
        let slack = keep - need;
        let share = slack / 4;
        let targets = (
            self.win_building + (slack - 3 * share),
            self.win_encoded + share,
            self.win_reply + share,
            self.win_body + share,
        );
        self.reset_window();
        Some(targets)
    }
}

/// One partition: its state, its log, and everything decided but not yet
/// released.
///
/// Maximum settled floor chain-hash results remembered per engine run.
/// Checks currently in flight live outside this cap and are never evicted.
pub const MAX_FLOOR_MEMO: usize = 256;

/// One earlier single-node run on the partition's continuing history line.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LineRun {
    /// The run's random nonce.
    pub nonce: u64,
    /// Durable position where that run began.
    pub floor: Lsn,
    /// Chain hash of the batch ending at `floor`, or 0 if empty / unchained.
    pub hash: u64,
    /// Durable floor of the run on the line that links back to this one (the
    /// current run's floor if this run is directly linked by the current run).
    pub next_floor: Lsn,
}

/// What a single-node engine remembers in memory of earlier runs from the
/// storage's run book so every resume is judged without reading the log on the
/// engine thread.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunHistory {
    /// Earlier runs reached from the current run by back links (sorted by
    /// `nonce` once installed on the engine).
    pub line: Vec<LineRun>,
    /// Booked run nonces not on the current line (sorted once installed).
    pub off_line: Vec<u64>,
    /// Whether the storage keeps a run book at all.
    pub has_book: bool,
    /// Whether the book read at open was at its full 256-entry capacity.
    pub book_full: bool,
    /// Floor of the oldest entry in the book for this partition.
    pub oldest_floor: Lsn,
    /// Whether the oldest booked run is on the line and has a non-zero back link.
    pub no_break: bool,
}

impl RunHistory {
    fn sort(&mut self) {
        self.line.sort_unstable_by_key(|r| r.nonce);
        self.off_line.sort_unstable();
        self.off_line.dedup();
    }

    fn find_line(&self, nonce: u64) -> Option<&LineRun> {
        self.line
            .binary_search_by_key(&nonce, |r| r.nonce)
            .ok()
            .map(|i| &self.line[i])
    }

    fn is_booked_off_line(&self, nonce: u64) -> bool {
        self.off_line.binary_search(&nonce).is_ok()
    }
}

/// Outcome of judging a resume mark's [`Run`] token.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Judgement {
    /// The history holds for this mark; continue with normal resume checks.
    Exact,
    /// A gap at `lsn`: give back the asked mark and run, then `Lagged(lsn)`.
    Gap(Lsn),
    /// History changed: give back the asked mark and run, then `Lagged(floor)`.
    Changed,
    /// Single-node rows 3 and 4: verify `(floor, hash)` on the catch-up follower.
    Check { floor: Lsn, hash: u64 },
}

/// A floor chain-hash check currently executing on the catch-up follower.
struct Checking {
    key: (Lsn, u64),
    waiters: Vec<u64>,
}

/// A newly created floor check waiting to be handed out by `take_catch_up`.
struct PendingCheck<T> {
    id: u64,
    floor: Lsn,
    hash: u64,
    token: T,
    key: Bytes,
}

/// Per-run memo of floor chain-hash checks: up to [`MAX_FLOOR_MEMO`] settled
/// results (FIFO eviction) plus all checks currently in flight (never evicted).
#[derive(Default)]
struct FloorMemo {
    settled: HashMap<(Lsn, u64), bool>,
    order: VecDeque<(Lsn, u64)>,
    checking_by_key: HashMap<(Lsn, u64), u64>,
    checking_by_id: HashMap<u64, Checking>,
    /// Number of in-flight checks whose `waiters` list is empty.
    orphans: usize,
    next_id: u64,
}

impl FloorMemo {
    fn settled(&self, key: (Lsn, u64)) -> Option<bool> {
        self.settled.get(&key).copied()
    }

    fn record_settled(&mut self, key: (Lsn, u64), holds: bool) {
        if self.settled.insert(key, holds).is_none() {
            self.order.push_back(key);
            while self.order.len() > MAX_FLOOR_MEMO {
                if let Some(oldest) = self.order.pop_front() {
                    self.settled.remove(&oldest);
                }
            }
        }
    }

    /// Joins an existing in-flight check for `key`, or allocates a new check id
    /// with [`CHECK_BIT`] set and returns `Some(check_id)` when a new check
    /// part must be queued for the follower.
    fn join_or_start(&mut self, key: (Lsn, u64), job_id: u64) -> Option<u64> {
        if let Some(&check_id) = self.checking_by_key.get(&key)
            && let Some(entry) = self.checking_by_id.get_mut(&check_id)
        {
            if entry.waiters.is_empty() {
                self.orphans -= 1;
            }
            entry.waiters.push(job_id);
            return None;
        }
        self.next_id = self.next_id.wrapping_add(1) & !CHECK_BIT;
        if self.next_id == 0 {
            self.next_id = 1;
        }
        let check_id = self.next_id | CHECK_BIT;
        self.checking_by_key.insert(key, check_id);
        self.checking_by_id.insert(
            check_id,
            Checking {
                key,
                waiters: vec![job_id],
            },
        );
        Some(check_id)
    }

    fn leave_waiter(&mut self, key: (Lsn, u64), job_id: u64) {
        let Some(&check_id) = self.checking_by_key.get(&key) else {
            return;
        };
        let Some(entry) = self.checking_by_id.get_mut(&check_id) else {
            return;
        };
        let was_non_empty = !entry.waiters.is_empty();
        entry.waiters.retain(|&w| w != job_id);
        if was_non_empty && entry.waiters.is_empty() {
            self.orphans += 1;
        }
    }

    fn finish(&mut self, check_id: u64) -> Option<Checking> {
        let entry = self.checking_by_id.remove(&check_id)?;
        self.checking_by_key.remove(&entry.key);
        if entry.waiters.is_empty() {
            self.orphans -= 1;
        }
        Some(entry)
    }

    fn clear(&mut self) {
        self.settled.clear();
        self.order.clear();
        self.checking_by_key.clear();
        self.checking_by_id.clear();
        self.orphans = 0;
    }
}

/// Maximum number of log appends tracked concurrently by [`Engine`].
const MAX_FLYING: usize = 16;

/// Fixed-capacity FIFO queue of in-flight log append end positions.
struct Flying {
    slots: [Lsn; MAX_FLYING],
    head: usize,
    len: usize,
    cap: usize,
}

impl Flying {
    fn new(cap: usize) -> Flying {
        Flying {
            slots: [Lsn::ZERO; MAX_FLYING],
            head: 0,
            len: 0,
            cap: cap.clamp(1, MAX_FLYING),
        }
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn is_full(&self) -> bool {
        self.len >= self.cap
    }

    fn front(&self) -> Option<Lsn> {
        (self.len > 0).then(|| self.slots[self.head])
    }

    fn back(&self) -> Option<Lsn> {
        (self.len > 0).then(|| self.slots[(self.head + self.len - 1) % MAX_FLYING])
    }

    fn push(&mut self, last: Lsn) {
        debug_assert!(self.len < self.cap);
        let idx = (self.head + self.len) % MAX_FLYING;
        self.slots[idx] = last;
        self.len += 1;
    }

    fn pop(&mut self) -> Option<Lsn> {
        if self.len == 0 {
            return None;
        }
        let last = self.slots[self.head];
        self.head = (self.head + 1) % MAX_FLYING;
        self.len -= 1;
        Some(last)
    }

    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }
}

#[derive(Copy, Clone)]
struct StagedObserverRecord {
    lsn: Lsn,
    record_idx: usize,
    envelope: Option<CausalEnvelope>,
}

struct PendingObserverRecord {
    lsn: Lsn,
    record_bytes: Bytes,
    envelope: Option<CausalEnvelope>,
}

/// Cached published body for the most recent record so single-subscriber
/// fan-out moves its `Bytes` directly without cloning while mid-record resume
/// can still read from `publish_buf` until that buffer shrinks.
enum CachedPublishBody {
    Span(usize),
    Shared(Bytes),
}

/// `T` is the token that says where an outcome goes. The engine hands it
/// back with the outcome and otherwise only hashes and compares it, to tell
/// one subscriber from another in constant time.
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
    /// Batch promise carried by `building` ([`Promise::Replicated`] when any
    /// command in the batch asked for replicated-memory acknowledgement,
    /// otherwise [`Promise::Durable`]).
    building_promise: Promise,
    /// The last positions of the batches currently in flight, oldest first.
    flying: Flying,
    /// Cleared as each append ends ([`Engine::append_stamp`]).
    stamp: Arc<CachePadded<AtomicU64>>,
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
    /// `wait_durable` outcomes indexed by their target durable `Lsn`, kept
    /// apart from `at_durable` so arbitrary target gates never head-of-line
    /// block `Durability::Relaxed` commands or earlier `wait_durable` calls.
    at_wait_durable: BTreeMap<Lsn, VecDeque<Held<A, T>>>,
    /// Total entries currently held across `at_wait_durable`.
    wait_durable_len: usize,
    /// The `seq` of the next outcome queued in any held queue.
    seq: u64,
    waiting: usize,
    /// How many requests the engine has taken ([`Engine::taken`]).
    taken: u64,
    pushes: usize,
    commits: VecDeque<Commit<A>>,
    /// Optional non-blocking observer notified once decided records become
    /// durable. `None` incurs zero allocations on the hot path.
    observer: Option<Arc<dyn WalObserver>>,
    /// Exclusive lock-free per-partition producer bound onto this `Engine`
    /// when supported by [`Self::observer`].
    observer_producer: Option<BoundObserverProducer>,
    /// Optional fact decryptor invoked uniformly on live committed deltas
    /// (matching [`StateCatchUpReader::with_decryptor`](crate::StateCatchUpReader::with_decryptor)).
    observer_decryptor: Option<Arc<dyn PayloadDecryptor>>,
    /// Default namespace assigned to non-enveloped live records.
    observer_default_namespace: NamespaceId,
    /// Optional explicit fallback HLC tie-breaker node identifier for
    /// non-enveloped live records (`None` uses `u64::from(cfg.partition)`).
    observer_node_id: Option<u64>,
    /// Zero-copy per-record indices staged into [`Self::building`] while the
    /// current batch is assembled.
    observer_building: Vec<StagedObserverRecord>,
    /// Refcounted batch-buffer slices awaiting durability before delivery to
    /// [`Self::observer`]. Remains empty (zero allocations) when no observer
    /// is installed.
    observer_pending: VecDeque<PendingObserverRecord>,
    /// Most recent causal envelope attached to an accepted command, if any.
    last_envelope: Option<CausalEnvelope>,
    /// Lazily allocated bounded index of recent per-LSN causal envelopes.
    envelopes: Option<Box<EnvelopeHistory>>,
    /// The system records written since [`Engine::watch_system`], until
    /// [`Engine::next_system`] hands each out once it is durable.
    system_out: VecDeque<SystemApplied>,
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
    /// Floor chain-hash checks waiting to be handed out ahead of catch-ups.
    pending_checks: VecDeque<PendingCheck<T>>,
    /// Catch-ups that could not park an item, while one is being parked.
    over: Vec<u64>,
    /// Primary-only subscription end requests collected while applying the
    /// current record. Keeps zero capacity until an application uses them.
    sub_ends: Vec<SubscriptionEnd>,
    /// Durable position recorded when the engine opened, before any append.
    open_floor: Lsn,
    /// Chain hash recorded when the engine opened (0 if empty or unchained).
    open_hash: u64,
    /// Whether the underlying log keeps a hash chain.
    has_chain: bool,
    /// Run token assigned to this engine (`None` if not installed).
    run: Option<Run>,
    /// In-memory line and booked nonces for single-node resume judgement.
    history: RunHistory,
    /// Settled and in-flight floor chain-hash checks for this run.
    memo: FloorMemo,
    /// What every message is refused with once the engine has stopped: a
    /// `Stopped` that gives the reason, or, after a step-down, a
    /// `NotLeader` that names the primary.
    stopped: Option<Refusal>,
    /// For an application without tables: why the engine stops, set when a
    /// record's `apply` broke a timer limit with timers it did not declare
    /// and left part of the record in the state. The engine stops with it
    /// once every record written before is durable (D610).
    breach_stop: Option<String>,
    /// Set while a call that runs the application or the hooks is under
    /// way. A call that panics never clears it, and the engine is poisoned
    /// from then on (DX11230).
    inside: bool,
    facts: Vec<A::Fact>,
    /// One fact as the application encodes it, into this buffer emptied
    /// first, before it is appended to its record in the batch being built.
    /// It keeps at most [`ENCODED_KEEP`] of room from one record to the next.
    encoded: Vec<u8>,
    /// The framed bytes of the record last refused for want of room in the
    /// batch being built: what a request set aside for it waits for.
    wanted: u32,
    /// The reply of the command being written, as the application encodes
    /// it, into this buffer emptied first. It keeps at most [`ENCODED_KEEP`]
    /// of room from one command to the next.
    reply: Vec<u8>,
    /// The scope of the command being decided, if it has an idempotency key
    /// and the scope is used: to write it into the record, while
    /// `idem_scope` is on, or to find the caller's own entry, while the
    /// table holds any entry for one scope. Empty when it is not taken; a
    /// scope taken is never empty.
    scope: Vec<u8>,
    publish_buf: PublishBuf,
    buf_trim: BufferTrim,
    timer_plan: TimerPlan,
    /// Due timers whose execution is temporarily backed off (`max_timers`
    /// count refusal, table bound, or read-only fence), keyed by timer id.
    timer_retries: HashMap<u64, Retry>,
    /// `timer_retry_ms`, in nanoseconds.
    timer_retry_ns: u64,
    /// The published `(topic, fact, body)` items of the most recent record for
    /// topics that had subscribers or catch-ups, so a resume inside the last
    /// assigned record in this run is served without waiting for durability.
    last_lsn: Lsn,
    last_items: Vec<(Bytes, Fact, CachedPublishBody)>,
    lagging: Vec<T>,
    stats: EngineStats,
    /// For an application with tables: the engine's table, its loads and
    /// the requests set aside. `None` for one with none, which pays one
    /// branch for it.
    tables: Option<Box<Tables<A, T>>>,
    /// Test-only hook: drop produced facts for unkeyed commands and take the
    /// no-record acceptance path.
    drop_unkeyed_facts: bool,
}

impl<A: App, T: Clone + Eq + Hash, H: Hooks<A>> Engine<A, T, H> {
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
        Engine::open_with_pending_dir(app, hooks, log, snapshot, cfg, None)
    }

    /// Like [`Engine::open`], additionally loading any companion
    /// `pending_erasures.bin` from `pending_dir` for a restored `snapshot` and
    /// attaching `pending_dir` as the bounded-memory spill directory before
    /// replaying WAL records after the snapshot.
    pub fn open_with_pending_dir(
        app: Arc<A>,
        hooks: H,
        log: Box<dyn Log>,
        snapshot: Option<(Lsn, &[u8])>,
        cfg: EngineConfig,
        pending_dir: Option<(Arc<dyn Dir>, usize)>,
    ) -> Result<Engine<A, T, H>, EngineError> {
        fits(&*log, false)?;
        let mut core = match snapshot {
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
        if let Some((dir, spill_threshold_bytes)) = pending_dir {
            if snapshot.is_some() {
                core.load_pending_erasures(dir, spill_threshold_bytes)?;
            } else {
                core.set_pending_dir(dir, spill_threshold_bytes);
            }
        }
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
        Engine::from_core_in(core, hooks, log, cfg, false, None)
    }

    /// [`Engine::from_core`], on a replication group's log when `group` is
    /// on: such a log must take the longest group record too, 6,052 bytes
    /// with its frame, so that every change of the group's members can be
    /// written ([`Engine::change`]), and a smaller one is refused with
    /// [`EngineError::LogTooSmall`] before anything is replayed. When
    /// `residency` is given, the new engine clears and reuses those tags for
    /// the edge's hints.
    pub(crate) fn from_core_in(
        mut core: Core<A>,
        hooks: H,
        mut log: Box<dyn Log>,
        cfg: EngineConfig,
        group: bool,
        residency: Option<Arc<Residency>>,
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
        if !core.app.tables().is_empty() && core.applied != last && !core.has_store() {
            // Its tables are the store's, which the standby keeps; the
            // engine holds what it reads of them and is built at the head
            // (DX28066). A copy that holds the store is brought there by the
            // replay below, through its store, as a standby would be.
            return Err(EngineError::Snapshot(format!(
                "an application with tables is opened at the head of its log, from its standby: \
                 the state is at {} and the log ends at {last}",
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
        core.set_partition_rule(cfg.partition_rule);
        core.set_idem_legacy_max_records(cfg.effective_idem_legacy_max_records());
        let mut failed = None;
        let mut last_envelope = None;
        let mut envelopes: Option<Box<EnvelopeHistory>> = None;
        let replayed = log.replay(core.applied.next(), &mut |lsn, payload| {
            if has_envelope_magic(payload)
                && let Ok((env, _)) = decode_enveloped_record(payload)
            {
                last_envelope = Some(env);
                envelopes.get_or_insert_with(Box::default).insert(lsn, env);
            }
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
        let open_chain = log.last_chain_hash();
        let has_chain = open_chain.is_some();
        let open_hash = if durable == Lsn::ZERO {
            0
        } else {
            open_chain.unwrap_or(0)
        };
        let soft = cfg.max_batch_bytes.min(hard / 2).max(1);
        let gather = Gather::new(log.shares_full_flushes());
        let now = core.at;
        let default_observer_decryptor = core.app.has_sealed_facts().then(|| {
            Arc::new(AppFactDecryptor::new(core.app.clone(), cfg.partition))
                as Arc<dyn PayloadDecryptor>
        });
        // The engine starts with an empty table at the head, from the
        // tables at the head: R is its first position.
        let tables = (!core.app.tables().is_empty()).then(|| {
            let mut tables = Box::new(Tables::new(
                core.app.tables(),
                &cfg,
                core.applied,
                residency,
            ));
            tables.newest = core.take_tables();
            tables
        });
        let flying = Flying::new(log.appends_in_flight());
        Ok(Engine {
            tables,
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
            building_promise: Promise::Durable,
            flying,
            stamp: Arc::default(),
            change: None,
            gather,
            ready: VecDeque::new(),
            at_settled: VecDeque::new(),
            at_durable: VecDeque::new(),
            at_wait_durable: BTreeMap::new(),
            wait_durable_len: 0,
            seq: 0,
            waiting: 0,
            taken: 0,
            pushes: 0,
            commits: VecDeque::new(),
            observer: None,
            observer_producer: None,
            observer_decryptor: default_observer_decryptor,
            observer_default_namespace: NamespaceId::DEFAULT,
            observer_node_id: None,
            observer_building: Vec::new(),
            observer_pending: VecDeque::new(),
            last_envelope,
            envelopes,
            system_out: VecDeque::new(),
            subs: Subs::with_rule(cfg.partition_rule),
            mem_subs: Subs::with_rule(cfg.partition_rule),
            jobs: Jobs::new(),
            mem_jobs: Vec::new(),
            starting: VecDeque::new(),
            pending_checks: VecDeque::new(),
            over: Vec::new(),
            sub_ends: Vec::new(),
            open_floor: durable,
            open_hash,
            has_chain,
            run: None,
            history: RunHistory::default(),
            memo: FloorMemo::default(),
            stopped: None,
            breach_stop: None,
            inside: false,
            facts: Vec::new(),
            encoded: Vec::new(),
            wanted: 0,
            reply: Vec::new(),
            scope: Vec::new(),
            publish_buf: PublishBuf::new(),
            buf_trim: BufferTrim::default(),
            timer_plan: TimerPlan::new(),
            timer_retries: HashMap::new(),
            timer_retry_ns: u64::from(cfg.timer_retry_ms) * 1_000_000,
            last_lsn: Lsn::ZERO,
            last_items: Vec::new(),
            lagging: Vec::new(),
            stats: EngineStats::default(),
            cfg,
            drop_unkeyed_facts: false,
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

    /// Installs or clears the non-blocking [`WalObserver`] notified after
    /// records become durable.
    pub fn set_observer(&mut self, observer: Option<Arc<dyn WalObserver>>) {
        if observer.is_some() && self.is_stopped() {
            return;
        }
        // Return any previously bound exclusive producer before replacing.
        self.observer_producer = None;
        if observer.is_none() {
            self.observer_building.clear();
            self.observer_pending.clear();
        }
        self.observer_producer = observer
            .as_ref()
            .and_then(|obs| obs.bind_partition_producer(self.cfg.partition));
        self.observer = observer;
    }

    /// Installs or clears an [`ObserverSender`] from
    /// [`observer_channel`](crate::observer_channel) directly on this engine,
    /// binding its lock-free SPSC producer onto the partition commit thread.
    pub fn set_observer_sender(&mut self, sender: Option<ObserverSender>) {
        self.set_observer(sender.map(ObserverSender::into_observer));
    }

    /// Returns the currently installed [`WalObserver`], if any.
    pub fn observer(&self) -> Option<&Arc<dyn WalObserver>> {
        self.observer.as_ref()
    }

    /// Installs or clears the [`PayloadDecryptor`] applied to live committed
    /// deltas before delivering them to [`Self::observer`], keeping live and
    /// caught-up deltas identical on encrypted logs.
    ///
    /// Passing `None` when [`App::has_sealed_facts`] is `true` restores the
    /// application's built-in [`App::open_fact_bytes`] decryptor so `Sealed`
    /// applications continue emitting plaintext observer deltas.
    pub fn set_observer_decryptor(&mut self, decryptor: Option<Arc<dyn PayloadDecryptor>>) {
        if decryptor.is_some() && self.is_stopped() {
            return;
        }
        self.observer_decryptor = decryptor.or_else(|| {
            self.core.app.has_sealed_facts().then(|| {
                Arc::new(AppFactDecryptor::new(
                    self.core.app.clone(),
                    self.cfg.partition,
                )) as Arc<dyn PayloadDecryptor>
            })
        });
    }

    /// Returns the currently installed live [`PayloadDecryptor`], if any.
    pub fn observer_decryptor(&self) -> Option<&Arc<dyn PayloadDecryptor>> {
        self.observer_decryptor.as_ref()
    }

    /// Sets the default [`NamespaceId`] assigned to live records lacking a
    /// [`CausalEnvelope`].
    pub fn set_observer_default_namespace(&mut self, namespace_id: NamespaceId) {
        if self.is_stopped() {
            return;
        }
        self.observer_default_namespace = namespace_id;
    }

    /// Returns the default [`NamespaceId`] assigned to non-enveloped live
    /// records.
    pub fn observer_default_namespace(&self) -> NamespaceId {
        self.observer_default_namespace
    }

    /// Sets an explicit fallback node identifier for synthesizing
    /// [`zr_base::HlcTimestamp`]s on non-enveloped live records (`None`
    /// restores the default `u64::from(self.partition())`).
    pub fn set_observer_node_id(&mut self, node_id: Option<u64>) {
        if node_id.is_some() && self.is_stopped() {
            return;
        }
        self.observer_node_id = node_id;
    }

    /// Active fallback node identifier used when synthesizing
    /// [`zr_base::HlcTimestamp`]s on non-enveloped live records.
    pub fn observer_node_id(&self) -> u64 {
        self.observer_node_id
            .unwrap_or_else(|| u64::from(self.cfg.partition))
    }

    /// Returns the [`CausalEnvelope`] attached to the most recently accepted
    /// causal command, if any.
    pub fn last_envelope(&self) -> Option<CausalEnvelope> {
        self.last_envelope
    }

    /// Looks up the [`CausalEnvelope`] attached to the command committed at
    /// `lsn` from the bounded in-memory history or, when `lsn` has aged out of
    /// memory or preceded a restored snapshot, from the retained write-ahead log.
    pub fn envelope_at(&self, lsn: Lsn) -> Option<CausalEnvelope> {
        if let Some(env) = self.envelopes.as_deref().and_then(|hist| hist.get(lsn)) {
            return Some(env);
        }
        if lsn == Lsn::ZERO || lsn > self.durable {
            return None;
        }
        let mut reader = self.log.reader().ok()?;
        let mut found = None;
        let _ = reader.read(lsn, self.hard.saturating_add(64), &mut |got_lsn, raw| {
            if got_lsn == lsn
                && has_envelope_magic(raw)
                && let Ok((env, _)) = decode_enveloped_record(raw)
            {
                found = Some(env);
            }
            if got_lsn >= lsn {
                Err(LogError::Stopped)
            } else {
                Ok(())
            }
        });
        found
    }

    /// The `(floor, chain_hash, has_chain)` recorded when this engine opened,
    /// before anything was appended.
    pub fn open_floor(&self) -> (Lsn, u64, bool) {
        (self.open_floor, self.open_hash, self.has_chain)
    }

    /// The first position the engine's log still holds.
    pub fn first_lsn(&self) -> Lsn {
        self.log.first()
    }

    /// The run token installed on this engine, if any.
    pub fn current_run(&self) -> Option<Run> {
        self.run
    }

    /// Installs this engine's [`Run`] token and earlier-run [`RunHistory`]
    /// before the partition begins serving.
    pub fn set_run(&mut self, run: Run, mut history: RunHistory) {
        if self.stopped.is_some() {
            return;
        }
        history.sort();
        self.run = Some(run);
        self.history = history;
    }

    /// Number of floor chain-hash checks currently in flight (waiting for a
    /// report from [`CatchUpFollower`](crate::CatchUpFollower)).
    pub fn checks_in_flight(&self) -> usize {
        self.memo.checking_by_id.len()
    }

    /// Number of catch-up jobs currently held by the engine, including resumes
    /// waiting on a floor check.
    pub fn catching_up(&self) -> usize {
        self.jobs.len()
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

    /// Whether a waiting batch carries a [`Promise::Replicated`] command while
    /// an earlier append is still in flight on the log.
    pub(crate) fn wants_memory_settle(&self) -> bool {
        self.stopped.is_none()
            && !self.flying.is_empty()
            && !self.building.is_empty()
            && self.building_promise == Promise::Replicated
    }

    /// The current incarnation of the partition's applied state
    /// ([`Core::incarnation`]).
    pub fn incarnation(&self) -> u32 {
        self.core.incarnation()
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
    ///
    /// An application without tables also poisons the engine when a
    /// record's `apply` sets timers it did not declare in
    /// [`App::apply_timers`] and breaks
    /// [`EngineConfig::max_timers`] or [`EngineConfig::max_timer_bytes`]:
    /// the state then holds part of that record. The record is refused, and
    /// so is every request after it, `Stopped`. The engine writes the records
    /// decided before it, and, if the record was a timer's, the timer's record
    /// with nothing else, so that it does not fire again after a restart. It
    /// stops once they are durable, with a reason that names the limit, and
    /// is then a stopped engine as above (D610).
    pub fn is_poisoned(&self) -> bool {
        self.inside || (self.core.is_poisoned() && !self.waits_state())
    }

    /// Stops the engine if an earlier call into the application never
    /// returned, or once what was written before a breach that left part of
    /// a record in the state is durable. First thing in every call that
    /// takes or gives anything (DX11230).
    fn check(&mut self) {
        if self.inside && self.stopped.is_none() {
            self.stop(crate::POISONED.to_string());
        }
        self.stop_after_breach();
    }

    /// Stops an engine without tables that a breach of a timer limit left
    /// with part of a record in its state, once every record it wrote
    /// before is durable and nothing is left to write (D610).
    fn stop_after_breach(&mut self) -> bool {
        if self.breach_stop.is_none()
            || self.stopped.is_some()
            || !self.flying.is_empty()
            || !self.building.is_empty()
            || self.change.is_some()
            || self.durable < self.assigned
        {
            return false;
        }
        if let Some(reason) = self.breach_stop.take() {
            self.stop(reason);
        }
        true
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
        self.stopped.is_some()
            || (self.waiting < self.cfg.max_waiting && self.batch_has_room() && !self.waits_state())
    }

    /// Closes the log at the end of a shutdown in order, when the engine is
    /// idle and has not stopped (D201). The engine is to be given nothing
    /// afterwards: an append would fail and stop it.
    pub fn close(&mut self) -> Result<(), LogError> {
        self.check();
        if self.stopped.is_some() || self.is_poisoned() {
            return Err(LogError::Stopped);
        }
        if !self.is_idle() || self.tables.as_ref().is_some_and(|t| !t.park.is_empty()) {
            return Err(LogError::Busy);
        }
        self.log.close()
    }

    /// Whether an append is on its way to the log.
    pub fn is_appending(&self) -> bool {
        !self.flying.is_empty()
    }

    /// A cell the engine stores 0 in as soon as it collects the end of an
    /// append, whatever its outcome, before it does anything else with it:
    /// before what waits for the append is released, and before the hooks
    /// told of it run. It stores nothing else there. Whoever begins the
    /// engine's writes may mark the cell as an append begins, for a thread
    /// that watches the disk from outside: a mark it reads is then that of
    /// an append still outstanding, even while a hook holds the thread
    /// that runs the engine. The cell has a line of its own; the cost is a
    /// store to it for each append.
    pub fn append_stamp(&self) -> Arc<CachePadded<AtomicU64>> {
        self.stamp.clone()
    }

    /// Tells the log that the engine has drained its in-flight appends and
    /// batch building to idle ([`Log::note_idle`]).
    pub fn note_idle(&mut self) {
        self.check();
        if self.is_idle() && !self.is_stopped() && !self.is_poisoned() {
            self.log.note_idle();
        }
    }

    /// Waits until the append in flight may have completed, or until
    /// `timeout` has passed; without one, parks the thread for `timeout` or
    /// until it is unparked. Then [`Engine::tick`] collects what there is.
    pub fn wait(&mut self, timeout: std::time::Duration) {
        self.check();
        if !self.flying.is_empty() {
            self.log.wait_append(timeout);
        } else {
            self.note_idle();
            std::thread::park_timeout(timeout);
        }
    }

    /// Whether [`Engine::wait`], called now on this thread, ends when the
    /// thread's bell rings, as well as when the append in flight may have
    /// completed ([`Log::wait_ends_on_bell`]).
    pub fn wait_ends_on_bell(&self) -> bool {
        !self.flying.is_empty() && self.log.wait_ends_on_bell()
    }

    /// Installs (or clears, with `None`) a Unix file descriptor that
    /// [`Engine::wait`] watches alongside any append in flight, returning
    /// whether the underlying log will watch it ([`Log::watch_fd`]).
    ///
    /// Clearing with `None` always forwards to the log so a stopped engine can
    /// still disarm a watched descriptor; installing `Some` on a stopped
    /// engine does nothing and returns `false`.
    pub fn watch_fd(&mut self, fd: Option<i32>) -> bool {
        if fd.is_some() && self.is_stopped() {
            return false;
        }
        self.log.watch_fd(fd)
    }

    /// Installs (or clears, with `None`) a wake callback invoked by any helper
    /// thread completing appends for this engine's log ([`Log::set_wake`]).
    ///
    /// Clearing with `None` always forwards to the log; installing `Some` on a
    /// stopped engine does nothing.
    pub fn set_wake(&mut self, wake: Option<Arc<dyn Fn() + Send + Sync>>) {
        if wake.is_some() && self.is_stopped() {
            return;
        }
        self.log.set_wake(wake);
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
    /// [`Engine::next_timer`]. For an application with tables, a load
    /// handed back or a version given counts as a message; a request set
    /// aside waits for one and leaves the engine idle.
    pub fn is_idle(&self) -> bool {
        self.flying.is_empty()
            && self.change.is_none()
            && self.building.is_empty()
            && self.ready.is_empty()
            && self.at_settled.is_empty()
            && self.at_durable.is_empty()
            && self.at_wait_durable.is_empty()
            && self.durable >= self.settled
            && self.tables.as_ref().is_none_or(|t| t.is_idle())
    }

    /// When the earliest timer is due, or when the batch held back for more
    /// commands is to be written ([`Engine::is_gathering`]), whichever is
    /// first. For an application with tables, also when the oldest request
    /// set aside for a load has waited `load_wait_ms`.
    pub fn next_timer(&self) -> Option<Timestamp> {
        if self.stopped.is_some() {
            None
        } else {
            // A poisoned engine fires no timer, however overdue.
            let due = if self.is_poisoned() {
                None
            } else {
                self.next_due()
            };
            [due, self.gather.until(), self.load_deadline()]
                .into_iter()
                .flatten()
                .min()
        }
    }

    /// A reader of the log for another thread. A poisoned engine gives
    /// none ([`Engine::is_poisoned`]).
    pub fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        if self.is_poisoned() {
            return Err(LogError::Stopped);
        }
        self.log.reader()
    }

    /// A thread-safe factory producing independent [`LogReader`] handles from
    /// any thread without asking the engine's thread, if the underlying log
    /// provides one. A poisoned engine gives `None`.
    pub fn reader_factory(&self) -> Option<zr_core::LogReaderFactory> {
        if self.is_poisoned() {
            return None;
        }
        self.log.reader_factory()
    }

    /// Combined capacity in bytes currently held by the engine's four reusable
    /// byte buffers (`building`, `encoded`, `reply`, and `body`).
    fn buffer_bytes(&self) -> usize {
        self.building.capacity()
            + self.encoded.capacity()
            + self.reply.capacity()
            + self.publish_buf.bytes_capacity()
    }

    /// Adds catch-up topic placement-key mismatches reported by a
    /// [`CatchUpFollower`](crate::CatchUpFollower) to
    /// [`EngineStats::publish_topic_mismatches`].
    pub fn note_publish_topic_mismatches(&mut self, count: u64) {
        self.check();
        if self.stopped.is_some() {
            return;
        }
        self.stats.publish_topic_mismatches =
            self.stats.publish_topic_mismatches.saturating_add(count);
    }

    /// Counters and gauges.
    pub fn stats(&self) -> EngineStats {
        let mut s = self.stats.clone();
        s.waiting = self.waiting;
        s.subscriptions = self.subscriptions();
        s.remembered = self.core.idem.len();
        s.timers = self.core.timers.len();
        s.max_timers = self.cfg.max_timers;
        s.max_timer_bytes = self.cfg.max_timer_bytes;
        s.assigned = self.assigned;
        s.durable = self.durable;
        s.stopped = self.stopped.is_some();
        (s.gathers, s.gather_timeouts) = self.gather.counts();
        if let Some(t) = &self.tables {
            s.parked = t.park.len();
            s.evicted = t.table.evicted;
            s.loads_dropped = t.dropped;
            s.window_nanos = t.breaches.window_nanos(self.now);
        }
        s
    }

    /// Number of durable timers currently cached in the bounded RAM prefetch
    /// window (or total in-RAM timers when no [`zr_state::DiskTimerWheel`] is
    /// configured).
    pub fn timer_prefetched_len(&self) -> usize {
        self.core.timer_prefetched_len()
    }

    /// Attaches a `zr-state`-backed [`zr_state::DiskTimerWheel`] to this
    /// engine's partition core so only timers within
    /// `config.prefetch_window_ms` (bounded by `config.max_prefetch_entries`)
    /// remain in RAM while long-horizon timers spill to `store`.
    pub fn set_disk_timer_wheel<S: zr_core::StateStore>(
        &mut self,
        store: S,
        config: zr_state::TimerWheelConfig,
    ) {
        self.check();
        if self.stopped.is_some() || self.is_poisoned() {
            return;
        }
        self.core.set_disk_timer_wheel(store, config);
        self.core.timers.prepare_due(self.now);
    }

    /// Attaches a factory opening a `zr-state`-backed [`zr_state::DiskTimerWheel`]
    /// on this engine's core and on any duplicate/restored core derived from it.
    #[doc(hidden)]
    pub fn set_disk_timer_wheel_factory(
        &mut self,
        factory: crate::TimerStoreFactory,
    ) -> Result<(), zr_core::StoreError> {
        self.check();
        if self.stopped.is_some() || self.is_poisoned() {
            return Ok(());
        }
        self.core.set_disk_timer_wheel_factory(factory)?;
        self.core.timers.prepare_due(self.now);
        Ok(())
    }

    /// Live entries held in the bounded hot RAM ring when backed by a
    /// [`crate::TtlIdempotencyStore`], or `None` when using the default
    /// in-RAM idempotency table.
    pub fn ttl_idem_ram_len(&self) -> Option<usize> {
        self.core.ttl_idem_ram_len()
    }

    /// Spilled idempotency records tracked in `zr-state` when backed by a
    /// [`crate::TtlIdempotencyStore`], or `None` when using the default
    /// in-RAM idempotency table.
    pub fn ttl_idem_spilled_count(&self) -> Option<u64> {
        self.core.ttl_idem_spilled_count()
    }

    /// Cumulative lookup, Bloom, spillover, and expiration statistics when
    /// backed by a [`crate::TtlIdempotencyStore`].
    pub fn ttl_idem_stats(&self) -> Option<crate::TtlIdemStats> {
        self.core.ttl_idem_stats()
    }

    /// Attaches a `zr-state`-backed [`crate::TtlIdempotencyStore`] to this
    /// engine's partition core so only `config.ram_capacity` hot entries and
    /// the partitioned counting Bloom filter remain in RAM while older
    /// unexpired keys spill to `store` and expire at `config.ttl_ms`.
    pub fn set_ttl_idempotency<S: zr_core::StateStore>(
        &mut self,
        store: S,
        config: crate::TtlIdemConfig,
    ) {
        self.check();
        if self.stopped.is_some() || self.is_poisoned() {
            return;
        }
        self.core.set_ttl_idempotency(store, config);
    }

    /// Attaches a factory opening a `zr-state`-backed [`crate::TtlIdempotencyStore`]
    /// on this engine's core and on any duplicate/restored core derived from it.
    #[doc(hidden)]
    pub fn set_ttl_idempotency_factory(
        &mut self,
        factory: crate::IdemStoreFactory,
    ) -> Result<(), zr_core::StoreError> {
        self.check();
        if self.stopped.is_some() || self.is_poisoned() {
            return Ok(());
        }
        self.core.set_ttl_idempotency_factory(factory)
    }

    /// Flushes any staged auxiliary disk-backed timer or TTL idempotency
    /// mutations to the backing state stores.
    pub fn flush_auxiliary_stores(&mut self) {
        self.check();
        if self.stopped.is_some() || self.is_poisoned() {
            return;
        }
        self.core.flush_auxiliary_stores();
    }

    // ---- input

    /// Test-only hook that drops facts emitted by unkeyed commands so they
    /// take the no-record acceptance fast path.
    #[doc(hidden)]
    pub fn set_drop_unkeyed_facts(&mut self, drop: bool) {
        self.check();
        if self.stopped.is_some() || self.is_poisoned() {
            return;
        }
        self.drop_unkeyed_facts = drop;
    }

    /// Gives the engine the time. Time never goes backwards: an earlier time
    /// than the last is ignored, so the times on records only increase.
    pub fn set_time(&mut self, now: Timestamp) {
        self.check();
        self.gather.clock_behind(now < self.now);
        if now > self.now {
            self.now = now;
            self.core.timers.prepare_due(self.now);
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
        self.command_with_meta(token, caller, idem, command, None, promise);
    }

    /// Decides a [`CausalCommand`], persisting its [`CausalEnvelope`] prefix in
    /// the write-ahead log record so committed deltas, catch-up readers, and
    /// [`Engine::envelope_at`] preserve causal context across restarts and past
    /// the in-memory cache window while keeping un-enveloped [`Engine::command`]
    /// records byte-identical to legacy `0.2.0`/`0.3.1` WAL records.
    pub fn command_causal(
        &mut self,
        token: T,
        caller: &Caller<'_>,
        idem: Option<IdemKey>,
        causal: CausalCommand<A::Command>,
        promise: Promise,
    ) {
        let meta = causal.meta();
        self.command_with_meta(token, caller, idem, causal.command, Some(meta), promise);
    }

    /// Decides a command under `promise`, optionally attaching [`CommandMeta`].
    ///
    /// Passing `meta: None` incurs zero heap allocations on the warm path.
    pub fn command_with_meta(
        &mut self,
        token: T,
        caller: &Caller<'_>,
        idem: Option<IdemKey>,
        command: A::Command,
        meta: Option<CommandMeta>,
        promise: Promise,
    ) {
        self.check();
        // A poisoned engine is stopped by now, and stays poisoned: the
        // call below refuses the command and runs nothing of the
        // application's.
        let poisoned = self.inside;
        self.inside = true;
        self.stats.commands += 1;
        if let Err(err) = self.core.read_only_fence.check_client_command() {
            self.refuse(token, err.to_refusal());
            self.inside = poisoned;
            return;
        }
        self.take_scope(caller, idem.is_some());
        if idem.is_some() && self.cfg.idem_scope && self.scope.len() > self.cfg.idem_scope_bytes {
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
        } else if let Some(refusal) = self.no_room() {
            self.refuse(token, refusal);
        } else if self.tables.is_some() {
            self.offer(
                caller,
                Request::Command {
                    token,
                    idem,
                    command,
                    meta: meta.map(Box::new),
                    promise,
                },
            );
        } else {
            self.decide(token, caller, idem, command, meta.map(Box::new), promise);
        }
        self.inside = poisoned;
    }

    /// Answers a repeat of a command already decided, found at `place`,
    /// with its stored reply, released at the point `at` names. Hands the
    /// token back when there is no such command.
    fn repeat(&mut self, token: T, key: &[u8], place: IdemPlace, at: Point) -> Option<T> {
        let scope = (!self.scope.is_empty()).then_some(&self.scope[..]);
        let owned_ttl = if self.core.idem.has_ttl_disk() {
            let Some(found) =
                self.core
                    .idem
                    .lookup_ttl_owned(place, key, scope, self.core.applied, self.now)
            else {
                return Some(token);
            };
            Some(found)
        } else {
            None
        };
        let (lsn, reply_bytes): (Lsn, &[u8]) = match owned_ttl.as_ref() {
            Some((lsn, reply)) => (*lsn, reply),
            None => {
                let Some(entry) = self.core.idem.get_at(place, key, scope, self.core.applied)
                else {
                    return Some(token);
                };
                (entry.lsn, &entry.reply)
            }
        };
        let position = Position {
            partition: self.cfg.partition,
            lsn,
        };
        let codec_ctx = CodecCtx::new(self.cfg.partition, key, position);
        let (outcome, wait_lsn) = if let Some(erased_at) = self.core.reply_erased_at(key, lsn) {
            (Outcome::ReplyErased { position }, lsn.max(erased_at))
        } else {
            match self.core.app.decode_reply(reply_bytes, &codec_ctx) {
                Ok(DecodeOutcome::Value(reply)) => (
                    Outcome::Accepted {
                        position,
                        reply,
                        duplicate: true,
                    },
                    lsn,
                ),
                Ok(DecodeOutcome::Erased { by }) => {
                    if by.partition == self.cfg.partition && by.lsn > lsn {
                        (Outcome::ReplyErased { position }, lsn.max(by.lsn))
                    } else {
                        (
                            Outcome::Refused(Refusal::new(
                                RefusalCode::Internal,
                                format!(
                                    "invalid erasure position: reply at partition {} lsn {} cannot be erased by partition {} lsn {}",
                                    self.cfg.partition, lsn.0, by.partition, by.lsn.0
                                ),
                            )),
                            lsn,
                        )
                    }
                }
                Ok(_) => (
                    Outcome::Refused(Refusal::new(
                        RefusalCode::Internal,
                        "the stored reply returned an unsupported decode outcome",
                    )),
                    lsn,
                ),
                Err(e) => (
                    Outcome::Refused(Refusal::new(
                        RefusalCode::Internal,
                        format!("the stored reply cannot be decoded: {e}"),
                    )),
                    lsn,
                ),
            }
        };
        self.stats.duplicates += 1;
        // The reply rests on the first command alone (and, when erased, on the
        // erasure record at `wait_lsn >= lsn`). Once `wait_lsn` has reached the
        // point this request waits for, the reply reveals nothing that has not,
        // so it waits for nothing (D161); before, it waits for it. A reply
        // that cannot be decoded is a refusal, and waits for the durable point.
        let (at, gate) = match &outcome {
            Outcome::Refused(_) => (Point::Durable, Lsn::ZERO),
            _ => (at, self.gate_at(wait_lsn)),
        };
        if wait_lsn <= self.point(at) {
            self.ready_at(gate, token, outcome);
        } else {
            self.hold_at(at, token, outcome);
        }
        None
    }

    /// Takes the scope a command's idempotency key is remembered for: the
    /// tenant after its length, then the principal, so that no two callers
    /// have one scope. With scopes off it is taken only while the table
    /// holds an entry for one scope, which only a record written with them
    /// on makes.
    fn take_scope(&mut self, caller: &Caller<'_>, idem: bool) {
        if idem {
            self.scope.clear();
            if self.cfg.idem_scope || self.core.idem.scoped() > 0 {
                put_var(&mut self.scope, caller.tenant.len() as u64);
                self.scope.extend_from_slice(caller.tenant);
                self.scope.extend_from_slice(caller.principal);
            }
        }
    }

    /// Runs the hook and `decide` for a command whose turn it is, and
    /// records what they decide. For an application with tables, hands the
    /// command back when it is to be set aside instead (`Aside`).
    fn decide(
        &mut self,
        token: T,
        caller: &Caller<'_>,
        idem: Option<IdemKey>,
        command: A::Command,
        meta: Option<Box<CommandMeta>>,
        promise: Promise,
    ) -> Option<(Aside, Request<A, T>)> {
        if let Err(err) = self.core.read_only_fence.check_client_command() {
            self.refuse(token, err.to_refusal());
            return None;
        }
        let at = Point::of(promise);
        let scope = (!self.scope.is_empty()).then_some(&self.scope[..]);
        let place = idem.map(|key| self.core.idem.place(key, caller.key, scope));
        let token = match place {
            Some(place) => self.repeat(token, caller.key, place, at)?,
            None => token,
        };
        // A repeat of a command that broke a limit within the last minute,
        // known by its idempotency key, is refused before it runs.
        if let (Some(place), Some(t)) = (place, self.tables.as_deref())
            && t.breaches.live(self.now)
            && let Some(breach) = t.breaches.repeat(
                Breaches::print(caller.key, &place.key().0.to_le_bytes(), &self.scope),
                self.now,
            )
        {
            self.refuse(token, repeat_refusal(breach));
            return None;
        }

        // The tables are read through the engine's table, with a recorder of
        // what it does not hold: a read it records makes the run a miss,
        // whatever the hook and `decide` return.
        let reads = self.tables.as_deref().map(Tables::reads);
        let mut ctx = DecideCtx::new(
            self.now,
            self.cfg.partition,
            self.assigned.next(),
            caller.key,
            caller.principal,
            caller.tenant,
        );
        if let Some(reads) = &reads {
            ctx = ctx.with_store(reads);
        }
        self.facts.clear();
        let decided = self
            .hooks
            .before_decide(&command, &ctx)
            .and_then(|replaced| {
                let decided_on = replaced.as_ref().unwrap_or(&command);
                self.core
                    .app
                    .decide(&self.core.state, decided_on, &ctx, &mut self.facts)
            });
        let mut named = None;
        if let Some(reads) = &reads
            && (reads.missed()
                || (decided.is_ok()
                    && reads
                        .named_missing(self.core.app.as_ref(), &self.facts)
                        .unwrap_or_else(|breach| {
                            named = Some(breach);
                            false
                        })))
        {
            // Nothing of the run is kept; it runs again once the data is in.
            self.facts.clear();
            return Some((
                Aside::Missed,
                Request::Command {
                    token,
                    idem,
                    command,
                    meta,
                    promise,
                },
            ));
        }
        let reply = match decided {
            Ok(reply) => reply,
            Err(rejection) => {
                self.facts.clear();
                self.stats.rejected += 1;
                self.hold(token, Outcome::Rejected(rejection));
                return None;
            }
        };
        if let Some(breach) = named {
            // The facts name more records for `apply` than one record may:
            // refused, and nothing has been touched (DX28219, step 1).
            self.facts.clear();
            self.stats.limit_breaches += 1;
            self.refuse_held(token, Refusal::new(RefusalCode::TooLarge, breach.detail()));
            return None;
        }
        if self.drop_unkeyed_facts && idem.is_none() && !self.facts.is_empty() {
            self.facts.clear();
        }
        if self.facts.is_empty() && idem.is_none() {
            // Nothing to record. The reply may still rest on facts that are
            // not durable yet, so it waits for them like any other.
            self.stats.accepted += 1;
            if promise == Promise::Replicated && !self.building.is_empty() {
                self.building_promise = Promise::Replicated;
            }
            let position = self.position();
            self.hold_at(
                at,
                token,
                Outcome::Accepted {
                    position,
                    reply,
                    duplicate: false,
                },
            );
            return None;
        }

        self.reply.clear();
        if idem.is_some() {
            let codec_ctx = CodecCtx::new(
                self.cfg.partition,
                caller.key,
                Position {
                    partition: self.cfg.partition,
                    lsn: self.assigned.next(),
                },
            );
            self.core
                .app
                .encode_reply(&reply, &codec_ctx, &mut self.reply);
            self.buf_trim.note_reply(self.reply.len());
        }
        let envelope = meta.as_deref().map(|m| m.envelope);
        let written = self.write_record(caller.key, place, None, caller.tenant, envelope.as_ref());
        if self.reply.capacity() > ENCODED_KEEP {
            // The room of one rare large reply is not kept for every command
            // after it, written or refused; the bound's room is, so that the
            // replies near the bound after it find theirs. A run of replies
            // over the bound grows the buffer for each and gives the room
            // over the bound back after it.
            self.reply.clear();
            self.reply.shrink_to(ENCODED_KEEP);
        }
        let lsn = match written {
            Ok(lsn) => lsn,
            Err((Cause::Room, _)) if self.tables.is_some() && !self.building.is_empty() => {
                // The record does not fit what is left of the batch: the run
                // is lost, and the command waits for the next batch.
                self.facts.clear();
                return Some((
                    Aside::NoRoom(self.wanted),
                    Request::Command {
                        token,
                        idem,
                        command,
                        meta,
                        promise,
                    },
                ));
            }
            Err((_, refusal)) => {
                // The application accepted the command on a state that may
                // hold records not yet durable, and the refusal tells as
                // much, so it waits for them as a rejection would.
                self.facts.clear();
                self.refuse_held(token, refusal);
                return None;
            }
        };
        self.stats.accepted += 1;
        if promise == Promise::Replicated {
            self.building_promise = Promise::Replicated;
        }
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
        self.apply_subscription_ends(lsn);
        if let Some(env) = envelope {
            self.last_envelope = Some(env);
            self.envelopes
                .get_or_insert_with(Box::default)
                .insert(lsn, env);
        }
        self.stage_observer_delta(lsn, caller.key, envelope);
        self.keep_for_hooks(lsn, caller.key);
        None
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
    pub fn query(&mut self, token: T, caller: &Caller<'_>, after: Option<Lsn>, query: A::Query) {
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
        query: A::Query,
        promise: Promise,
    ) {
        self.query_with_incarnation(token, caller, after, None, query, promise);
    }

    /// Answers a query, as [`Engine::query_with`] does, checking `after` in
    /// `after_incarnation` (or the current incarnation when `None`).
    pub fn query_with_incarnation(
        &mut self,
        token: T,
        caller: &Caller<'_>,
        after: Option<Lsn>,
        after_incarnation: Option<u32>,
        query: A::Query,
        promise: Promise,
    ) {
        self.check();
        if let Some(refusal) = self.no_room() {
            return self.refuse(token, refusal);
        }
        match (after, after_incarnation) {
            (None, Some(_)) => {
                return self.refuse(
                    token,
                    Refusal::new(
                        RefusalCode::BadMessage,
                        "an incarnation of \"after\" with no \"after\"",
                    ),
                );
            }
            (Some(lsn), inc) => {
                if let Err(refusal) = self.core.check_position(inc, lsn, self.cfg.retry_after_ms) {
                    return self.refuse(token, refusal);
                }
                if lsn > self.assigned {
                    // As the gateway refuses a position of another partition. It
                    // tells how far the partition has gone, so it waits as the
                    // answer would.
                    return self.refuse_held(token, Refusal::no_such_position());
                }
            }
            (None, None) => {}
        }
        if self.tables.is_some() {
            self.offer(
                caller,
                Request::Query {
                    token,
                    after,
                    query,
                    promise,
                },
            );
            return;
        }
        self.answer(token, caller, after, query, promise);
    }

    /// Answers a query whose turn it is, released at the point `promise`
    /// names. For an application with tables, hands the query back when its
    /// run missed, to be set aside.
    fn answer(
        &mut self,
        token: T,
        caller: &Caller<'_>,
        after: Option<Lsn>,
        query: A::Query,
        promise: Promise,
    ) -> Option<Request<A, T>> {
        let reads = self.tables.as_deref().map(Tables::reads);
        let mut ctx = QueryCtx::new(
            self.cfg.partition,
            self.assigned,
            caller.key,
            caller.principal,
            caller.tenant,
        );
        if let Some(reads) = &reads {
            ctx = ctx.with_store(reads);
        }
        let (app, state) = (&self.core.app, &self.core.state);
        let answered = catch_unwind(AssertUnwindSafe(|| app.query(state, &query, &ctx)));
        if reads.as_ref().is_some_and(Reads::missed) {
            return Some(Request::Query {
                token,
                after,
                query,
                promise,
            });
        }
        match answered {
            Ok(answer) => {
                self.stats.queries += 1;
                let position = self.position();
                self.hold_at(
                    Point::of(promise),
                    token,
                    Outcome::Answer { position, answer },
                );
            }
            Err(payload) => {
                let refusal = Refusal::new(
                    RefusalCode::Internal,
                    format!(
                        "the application panicked while it answered the query: {}",
                        panic_text(&*payload)
                    ),
                );
                // What the panic said came from reading the state.
                self.refuse_held(token, refusal);
            }
        }
        None
    }

    /// Passes `payload` on to the subscribers of `key`, in order with that
    /// key's commands. Nothing is written.
    pub fn signal(&mut self, token: T, key: &[u8], payload: Bytes) {
        self.check();
        if let Some(refusal) = self.no_room() {
            return self.refuse(token, refusal);
        }
        if self
            .tables
            .as_ref()
            .is_some_and(|t| t.park.chain(key).is_some())
        {
            // Behind the requests set aside for its key, in order with them.
            self.offer(&Caller::key(key), Request::Signal { token, payload });
            return;
        }
        self.pass_on(token, key, payload);
    }

    fn pass_on(&mut self, token: T, key: &[u8], payload: Bytes) {
        self.stats.signals += 1;
        let position = self.position();
        self.push_to_subscribers(key, Place::whole(position), payload);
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
                if self.key_subscriptions(key) >= self.cfg.max_subscriptions_per_key {
                    self.stats.key_subscription_refusals += 1;
                    return self.refuse(token, self.key_sub_limit_refusal());
                }
                let at = Point::of(promise);
                let gate = self.gate();
                self.subs_at(at)
                    .add_with_caller(key, token.clone(), gate, None);
                at
            }
        };
        let position = self.position();
        let mark = Mark::new(Place::whole(position), self.run);
        self.hold_at(at, token, Outcome::Subscribed { mark });
    }

    /// Subscribes `caller` to `key` (live when `after` is `None`, or resuming
    /// after `after` when `Some`), consulting [`App::admit`] on the partition
    /// thread in order with commands.
    ///
    /// An admitted subscription is registered immediately at admission (not
    /// when `Subscribed` is released after durability), so a removal applied
    /// between admission and durability finds and ends it cleanly. Both
    /// `Subscribed` and application refusals from [`App::admit`] are held
    /// until every record decided before them is durable.
    ///
    /// For an application that declares kernel tables ([`App::tables`]), a
    /// subscribe runs behind any requests parked for `key` and is parked and
    /// retried if [`App::admit`] reads data not yet in memory.
    ///
    /// Subscriptions opened here record `caller` verbatim so
    /// [`ApplyCtx::end_subscriptions_for`](zr_core::ApplyCtx::end_subscriptions_for)
    /// matches only exact-byte principals and never ends anonymous
    /// subscriptions created through [`Engine::subscribe`] or
    /// [`Engine::subscribe_after`].
    pub fn subscribe_as(&mut self, token: T, caller: &[u8], key: &[u8], after: Option<Mark>) {
        self.subscribe_as_with(token, caller, key, after, None, Promise::Durable);
    }

    /// Subscribes `caller` to `key`, as [`Engine::subscribe_as`] does, using
    /// `after_incarnation` when `after` is `Some` and releasing admitted
    /// outcomes at the point `promise` names.
    ///
    /// Application refusals from [`App::admit`] are always held until the
    /// durable point because they depend on state that may include undurable
    /// records.
    pub fn subscribe_as_with(
        &mut self,
        token: T,
        caller: &[u8],
        key: &[u8],
        after: Option<Mark>,
        after_incarnation: Option<u32>,
        promise: Promise,
    ) {
        self.subscribe_as_judged(token, caller, key, after, after_incarnation, promise, None);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn subscribe_as_judged(
        &mut self,
        token: T,
        caller: &[u8],
        key: &[u8],
        after: Option<Mark>,
        after_incarnation: Option<u32>,
        promise: Promise,
        override_judgement: Option<Judgement>,
    ) {
        self.check();
        if let Some(refusal) = self.no_room() {
            return self.refuse(token, refusal);
        }
        if let Some(mark) = after {
            if mark.fact().is_untold() {
                return self.refuse(
                    token,
                    Refusal::new(
                        RefusalCode::BadMessage,
                        "a mark must name a fact or the whole record",
                    ),
                );
            }
            if mark.lsn() == Lsn::ZERO && !mark.fact().is_whole() {
                return self.refuse(
                    token,
                    Refusal::new(
                        RefusalCode::BadMessage,
                        "a mark with a fact at position zero names no record",
                    ),
                );
            }
            if mark.partition() != self.cfg.partition {
                return self.refuse_held(token, Refusal::no_such_position());
            }
            if let Err(refusal) =
                self.core
                    .check_position(after_incarnation, mark.lsn(), self.cfg.retry_after_ms)
            {
                return self.refuse(token, refusal);
            }
        }
        let req_caller = Caller::new(key, caller, b"");
        if self.tables.is_some() {
            self.offer(
                &req_caller,
                Request::Subscribe {
                    token,
                    after,
                    promise,
                    override_judgement,
                },
            );
            return;
        }
        let _ = self.run_admit(token, &req_caller, after, promise, override_judgement);
    }

    fn run_admit(
        &mut self,
        token: T,
        caller: &Caller<'_>,
        after: Option<Mark>,
        promise: Promise,
        override_judgement: Option<Judgement>,
    ) -> Option<Request<A, T>> {
        if self.is_subscribed(&token, caller.key) || self.jobs.find(&token, caller.key).is_some() {
            self.refuse(
                token,
                Refusal::new(RefusalCode::BadMessage, "already subscribed to the key"),
            );
            return None;
        }
        let reads = self.tables.as_deref().map(Tables::reads);
        let empty_ctx = QueryCtx::new(
            self.cfg.partition,
            self.assigned,
            caller.key,
            caller.principal,
            caller.tenant,
        );
        let store: &dyn StateRead = match &reads {
            Some(reads) => reads,
            None => empty_ctx.store,
        };
        let asked_lsn = after.map(Mark::lsn);
        let (app, state) = (&self.core.app, &self.core.state);
        let decision = catch_unwind(AssertUnwindSafe(|| {
            app.admit(state, caller.key, caller.principal, asked_lsn, store)
        }));
        if reads.as_ref().is_some_and(Reads::missed) {
            return Some(Request::Subscribe {
                token,
                after,
                promise,
                override_judgement,
            });
        }
        let decision = match decision {
            Ok(decision) => decision,
            Err(payload) => {
                let refusal = Refusal::new(
                    RefusalCode::Internal,
                    format!(
                        "the application panicked while admitting a subscription: {}",
                        panic_text(&*payload)
                    ),
                );
                // What the panic said came from reading the state.
                self.refuse_held(token, refusal);
                return None;
            }
        };
        let principal = Some(Bytes::copy_from_slice(caller.principal));
        match decision {
            Admit::Yes => match after {
                None => self.register_live_new(token, caller.key, promise, principal),
                Some(mark) => self.register_after(
                    token,
                    caller.key,
                    mark,
                    promise,
                    override_judgement,
                    principal,
                ),
            },
            Admit::From(lsn) => {
                let mark = Mark::new(
                    Place::whole(Position {
                        partition: self.cfg.partition,
                        lsn,
                    }),
                    self.run,
                );
                // Chosen from current state on this run, so judge as exact.
                self.register_after(
                    token,
                    caller.key,
                    mark,
                    promise,
                    Some(Judgement::Exact),
                    principal,
                );
            }
            Admit::Refuse(refusal) => {
                self.refuse_held(token, refusal);
            }
            _ => {
                self.refuse_held(
                    token,
                    Refusal::new(
                        RefusalCode::Unsupported,
                        "unknown subscription admission decision",
                    ),
                );
            }
        }
        None
    }

    fn register_live_new(&mut self, token: T, key: &[u8], promise: Promise, caller: Option<Bytes>) {
        if self.subscriptions() >= self.cfg.max_subscriptions {
            return self.refuse(token, Refusal::overloaded(self.cfg.retry_after_ms));
        }
        if self.key_subscriptions(key) >= self.cfg.max_subscriptions_per_key {
            self.stats.key_subscription_refusals += 1;
            return self.refuse(token, self.key_sub_limit_refusal());
        }
        let at = Point::of(promise);
        let gate = self.gate();
        self.subs_at(at)
            .add_with_caller(key, token.clone(), gate, caller);
        let position = self.position();
        let mark = Mark::new(Place::whole(position), self.run);
        self.hold_at(at, token, Outcome::Subscribed { mark });
    }

    /// Subscribes `token` to what is published for `key` after `after`, a
    /// [`Mark`] (or [`Position`]) of this partition: first the items of the
    /// facts after the mark's fact in its record, then those of every later
    /// record, then everything published from now on, as `Push` outcomes for
    /// the same token.
    ///
    /// What came before now is read from the log, but not here: once the
    /// `Subscribed` comes out, [`Engine::take_catch_up`] hands the reading
    /// out for a [`CatchUpFollower`](crate::CatchUpFollower) on another
    /// thread, and the items published meanwhile wait for it to report with
    /// [`Engine::caught_up`]. Only records that are durable are read. A
    /// resume inside the last assigned record of this run is served directly
    /// from the items published for it.
    ///
    /// A mark the log no longer holds the needed records for (D48) gets a
    /// `Subscribed` and then at once `Lagged`, at the first position the log
    /// holds. A mark naming another partition or a position the partition has
    /// not reached is refused, once every record decided before it is durable,
    /// and so is (at once) a token already subscribed to the key, or a mark
    /// with a fact at position zero. Over `max_catching_up` catch-ups (plus
    /// checks in flight with no waiting resume) at once, the subscribe is
    /// refused as overloaded.
    ///
    /// Every subscribe gets exactly one answer, `Subscribed` or a refusal,
    /// whatever happens to the subscription after it. Until the answer comes
    /// out, the subscribe counts once against `max_waiting`.
    ///
    /// A resume whose answer rests on the log where the mark's run began waits
    /// for a [`CatchUpFollower`](crate::CatchUpFollower) to check the log
    /// there, and is answered once the check is reported. Its `Subscribed`
    /// comes out after the check, so the replies to requests made after the
    /// resume can come out before it. If the subscription ends first, its
    /// `Subscribed` still comes first, giving back the asked mark and run, and
    /// then what ends it. A subscription ends this way when it is unsubscribed,
    /// when its subscriber goes away, when more is published for its key than
    /// can be parked, or when the engine stops or ends its subscriptions. The
    /// check goes on, and later resumes use its result.
    ///
    /// A record that publishes several items gives each its fact's index, so a
    /// subscriber that resumes after a whole-record mark gets none of that
    /// record's items again. Signals carry [`Fact::WHOLE`], are not in the log
    /// and are not caught up on.
    pub fn subscribe_after(&mut self, token: T, key: &[u8], after: impl Into<Mark>) {
        self.subscribe_after_with(token, key, after, Promise::Durable);
    }

    /// Subscribes after a mark, as [`Engine::subscribe_after`] does,
    /// read at the point `promise` names, as [`Engine::subscribe_with`]
    /// says. The history is read from the log as far as it is durable.
    pub fn subscribe_after_with(
        &mut self,
        token: T,
        key: &[u8],
        after: impl Into<Mark>,
        promise: Promise,
    ) {
        self.subscribe_after_judged(token, key, after.into(), None, promise, None);
    }

    /// Subscribes after a mark, as [`Engine::subscribe_after_with`] does,
    /// checking the mark's position in `after_incarnation` (or the current
    /// incarnation when `None`).
    pub fn subscribe_after_with_incarnation(
        &mut self,
        token: T,
        key: &[u8],
        after: impl Into<Mark>,
        after_incarnation: Option<u32>,
        promise: Promise,
    ) {
        self.subscribe_after_judged(token, key, after.into(), after_incarnation, promise, None);
    }

    /// Answers `token` with [`Outcome::Durable`] once `lsn` in `incarnation`
    /// is durable, waiting at the durable point when `incarnation` is current
    /// and `lsn` is assigned but not yet durable.
    ///
    /// Refuses `PositionLost` with `(incarnation, boundary)` when `lsn` lies
    /// above a closed incarnation's boundary, `NotCaughtUp` with the server's
    /// current incarnation when `incarnation` is above it, and `BadMessage`
    /// (held) when `incarnation` is current and `lsn` has not been assigned.
    pub fn wait_durable(&mut self, token: T, incarnation: u32, lsn: Lsn) {
        self.check();
        if let Some(refusal) = self.no_room() {
            return self.refuse(token, refusal);
        }
        if let Err(refusal) =
            self.core
                .check_position(Some(incarnation), lsn, self.cfg.retry_after_ms)
        {
            return self.refuse(token, refusal);
        }
        let reply = Outcome::Durable {
            incarnation,
            position: Position {
                partition: self.cfg.partition,
                lsn,
            },
        };
        if incarnation < self.core.incarnation() || lsn <= self.durable {
            return self.ready_now(token, reply);
        }
        if lsn > self.assigned {
            return self.refuse_held(token, Refusal::no_such_position());
        }
        self.hold_wait_durable(lsn, token, reply);
    }

    /// Answers `token` with [`Outcome::Boundaries`] listing each closed
    /// `(incarnation, boundary)` strictly after `since`, or all closed
    /// incarnations when `since` is `None`.
    pub fn boundaries(&mut self, token: T, since: Option<u32>) {
        self.check();
        if let Some(refusal) = self.no_room() {
            return self.refuse(token, refusal);
        }
        let list = self.core.boundaries_since(since);
        self.ready_now(token, Outcome::Boundaries(list));
    }

    /// Judges `mark` on a single node using only in-memory run history and the
    /// floor memo; never reads the log.
    fn judge_single_node(&self, mark: Mark) -> Judgement {
        let (Some(cur), Some(tok)) = (self.run, mark.run) else {
            return Judgement::Exact;
        };
        let p = mark.lsn();
        let check_floor = |floor: Lsn, hash: u64| -> Judgement {
            if floor > self.assigned {
                return Judgement::Changed;
            }
            if floor == Lsn::ZERO || hash == 0 || !self.has_chain || floor < self.log.first() {
                return Judgement::Exact;
            }
            if let Some(holds) = self.memo.settled((floor, hash)) {
                return if holds {
                    Judgement::Exact
                } else {
                    Judgement::Changed
                };
            }
            Judgement::Check { floor, hash }
        };
        // A group token presented at a single node is judged by rows 3 and 5 alone.
        if tok.kind.is_group() {
            return if p <= tok.floor {
                check_floor(tok.floor, tok.hash)
            } else {
                Judgement::Changed
            };
        }
        // Row 1: same nonce as this run.
        if tok.id == cur.id {
            return if (tok.kind, tok.floor, tok.hash) == (cur.kind, cur.floor, cur.hash) {
                Judgement::Exact
            } else {
                Judgement::Changed
            };
        }
        // Row 2: nonce names a run on the continuing line.
        if let Some(entry) = self.history.find_line(tok.id) {
            if (tok.floor, tok.hash) != (entry.floor, entry.hash) {
                return Judgement::Changed;
            }
            return if p <= entry.next_floor {
                Judgement::Exact
            } else {
                Judgement::Gap(entry.next_floor)
            };
        }
        // Row 3: not on the line, and P <= F.
        if p <= tok.floor {
            return check_floor(tok.floor, tok.hash);
        }
        // Row 4: unbooked Strict run with no book, or older than a full break-free book.
        if !self.history.is_booked_off_line(tok.id)
            && tok.kind == RunKind::Strict
            && (!self.history.has_book
                || (self.history.book_full
                    && self.history.no_break
                    && tok.floor <= self.history.oldest_floor))
        {
            return check_floor(tok.floor, tok.hash);
        }
        // Row 5: history changed.
        Judgement::Changed
    }

    fn run_floor(&self) -> Lsn {
        self.run.map_or(self.open_floor, |r| r.floor)
    }

    pub(crate) fn subscribe_after_judged(
        &mut self,
        token: T,
        key: &[u8],
        mark: Mark,
        after_incarnation: Option<u32>,
        promise: Promise,
        override_judgement: Option<Judgement>,
    ) {
        self.check();
        if let Some(refusal) = self.no_room() {
            return self.refuse(token, refusal);
        }
        if mark.fact().is_untold() {
            return self.refuse(
                token,
                Refusal::new(
                    RefusalCode::BadMessage,
                    "a mark must name a fact or the whole record",
                ),
            );
        }
        if mark.lsn() == Lsn::ZERO && !mark.fact().is_whole() {
            return self.refuse(
                token,
                Refusal::new(
                    RefusalCode::BadMessage,
                    "a mark with a fact at position zero names no record",
                ),
            );
        }
        let partition = self.cfg.partition;
        if mark.partition() != partition {
            return self.refuse_held(token, Refusal::no_such_position());
        }
        if let Err(refusal) =
            self.core
                .check_position(after_incarnation, mark.lsn(), self.cfg.retry_after_ms)
        {
            return self.refuse(token, refusal);
        }
        self.register_after(token, key, mark, promise, override_judgement, None);
    }

    fn register_after(
        &mut self,
        token: T,
        key: &[u8],
        mark: Mark,
        promise: Promise,
        override_judgement: Option<Judgement>,
        caller: Option<Bytes>,
    ) {
        let partition = self.cfg.partition;
        let at = Point::of(promise);
        let gate = self.gate();
        let judgement = override_judgement.unwrap_or_else(|| self.judge_single_node(mark));
        match judgement {
            Judgement::Exact => {}
            Judgement::Gap(lsn) => {
                if self.is_subscribed(&token, key) || self.jobs.find(&token, key).is_some() {
                    return self.refuse(
                        token,
                        Refusal::new(RefusalCode::BadMessage, "already subscribed to the key"),
                    );
                }
                self.hold_at(at, token.clone(), Outcome::Subscribed { mark });
                self.stats.lagged += 1;
                self.push_held(
                    at,
                    gate,
                    Class::Notice,
                    token,
                    Outcome::Lagged {
                        key: Bytes::copy_from_slice(key),
                        position: Position { partition, lsn },
                    },
                );
                return;
            }
            Judgement::Changed => {
                if self.is_subscribed(&token, key) || self.jobs.find(&token, key).is_some() {
                    return self.refuse(
                        token,
                        Refusal::new(RefusalCode::BadMessage, "already subscribed to the key"),
                    );
                }
                let floor = self.run_floor();
                self.hold_at(at, token.clone(), Outcome::Subscribed { mark });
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
                            lsn: floor,
                        },
                    },
                );
                return;
            }
            Judgement::Check { floor, hash } => {
                if self.is_subscribed(&token, key) || self.jobs.find(&token, key).is_some() {
                    return self.refuse(
                        token,
                        Refusal::new(RefusalCode::BadMessage, "already subscribed to the key"),
                    );
                }
                if self.subscriptions() >= self.cfg.max_subscriptions
                    || self.jobs.len() + self.memo.orphans >= self.cfg.max_catching_up
                {
                    return self.refuse(token, Refusal::overloaded(self.cfg.retry_after_ms));
                }
                if self.key_subscriptions(key) >= self.cfg.max_subscriptions_per_key {
                    self.stats.key_subscription_refusals += 1;
                    return self.refuse(token, self.key_sub_limit_refusal());
                }
                let skip = (!mark.fact().is_whole()).then_some(mark.fact());
                let key_bytes = Bytes::copy_from_slice(key);
                let mut job = Job::new(
                    token.clone(),
                    key_bytes.clone(),
                    caller,
                    mark.lsn(),
                    skip,
                    self.assigned,
                    gate,
                );
                job.check = Some(Box::new(mark));
                let job_id = self.jobs.add(job);
                if at == Point::Settled {
                    self.mem_jobs.push(job_id);
                }
                self.waiting += 1;
                self.taken += 1;
                if let Some(check_id) = self.memo.join_or_start((floor, hash), job_id) {
                    self.pending_checks.push_back(PendingCheck {
                        id: check_id,
                        floor,
                        hash,
                        token,
                        key: key_bytes,
                    });
                }
                return;
            }
        }
        if mark.lsn() > self.assigned {
            // As the gateway refuses a position of another partition, and
            // held as the query's refusal is.
            return self.refuse_held(token, Refusal::no_such_position());
        }
        if mark.lsn() == self.assigned && mark.fact().is_whole() {
            if caller.is_some() {
                if self.is_subscribed(&token, key) || self.jobs.find(&token, key).is_some() {
                    return self.refuse(
                        token,
                        Refusal::new(RefusalCode::BadMessage, "already subscribed to the key"),
                    );
                }
                return self.register_live_new(token, key, promise, caller);
            }
            return self.subscribe_with(token, key, promise);
        }
        if self.is_subscribed(&token, key) || self.jobs.find(&token, key).is_some() {
            return self.refuse(
                token,
                Refusal::new(RefusalCode::BadMessage, "already subscribed to the key"),
            );
        }
        let position = mark.position();
        let skip = (!mark.fact().is_whole()).then_some(mark.fact());
        let first_needed = if skip.is_some() {
            mark.lsn()
        } else {
            mark.lsn().next()
        };
        let first = self.log.first();
        if first_needed < first {
            // The records after it are gone (D48).
            self.hold_at(at, token.clone(), Outcome::Subscribed { mark });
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
        if let Some(asked_fact) = skip
            && mark.lsn() == self.assigned
            && self.last_lsn == mark.lsn()
            && self.last_items.iter().any(|(t, _, _)| t.as_ref() == key)
        {
            if self.subscriptions() >= self.cfg.max_subscriptions {
                return self.refuse(token, Refusal::overloaded(self.cfg.retry_after_ms));
            }
            if self.key_subscriptions(key) >= self.cfg.max_subscriptions_per_key {
                self.stats.key_subscription_refusals += 1;
                return self.refuse(token, self.key_sub_limit_refusal());
            }
            let reply_mark = Mark::new(mark.place, self.run);
            self.hold_at(at, token.clone(), Outcome::Subscribed { mark: reply_mark });
            let remaining = self
                .last_items
                .iter()
                .filter(|(t, fi, _)| t.as_ref() == key && *fi > asked_fact)
                .count();
            let topic = Bytes::copy_from_slice(key);
            if self.pushes + remaining > self.cfg.max_pushes {
                self.stats.lagged += 1;
                self.push_held(
                    at,
                    gate,
                    Class::Notice,
                    token,
                    Outcome::Lagged {
                        key: topic,
                        position,
                    },
                );
                return;
            }
            for i in 0..self.last_items.len() {
                if self.last_items[i].0.as_ref() == key && self.last_items[i].1 > asked_fact {
                    let fi = self.last_items[i].1;
                    let body = match &self.last_items[i].2 {
                        CachedPublishBody::Shared(b) => b.clone(),
                        CachedPublishBody::Span(idx) => Bytes::copy_from_slice(
                            self.publish_buf.get(*idx).map_or(&[], |(_, raw)| raw),
                        ),
                    };
                    self.pushes += 1;
                    self.stats.pushes += 1;
                    self.push_held(
                        at,
                        gate,
                        Class::Push,
                        token.clone(),
                        Outcome::Push {
                            key: topic.clone(),
                            place: Place::new(position, fi),
                            body,
                        },
                    );
                }
            }
            self.subs_at(at).add_with_caller(key, token, gate, caller);
            return;
        }
        if self.subscriptions() >= self.cfg.max_subscriptions
            || self.jobs.len() + self.memo.orphans >= self.cfg.max_catching_up
        {
            return self.refuse(token, Refusal::overloaded(self.cfg.retry_after_ms));
        }
        if self.key_subscriptions(key) >= self.cfg.max_subscriptions_per_key {
            self.stats.key_subscription_refusals += 1;
            return self.refuse(token, self.key_sub_limit_refusal());
        }
        let key = Bytes::copy_from_slice(key);
        let id = self.jobs.add(Job::new(
            token.clone(),
            key,
            caller,
            mark.lsn(),
            skip,
            self.assigned,
            gate,
        ));
        if at == Point::Settled {
            self.mem_jobs.push(id);
        }
        self.waiting += 1;
        self.taken += 1;
        let reply_mark = Mark::new(mark.place, self.run);
        self.push_held(
            at,
            gate,
            Class::CatchUp(id),
            token,
            Outcome::Subscribed { mark: reply_mark },
        );
    }

    /// Ends the subscription of `token` to `key`. The token must equal the
    /// one that subscribed. Answers `Unsubscribed` whether or not there was
    /// such a subscription.
    ///
    /// A subscription catching up is answered once its follower has
    /// stopped, so that nothing comes for it after the answer. A resume still
    /// waiting for a check of the log is answered `Subscribed` first, giving
    /// back the asked mark and run, then `Unsubscribed`, at once. A
    /// subscribe still set aside, for the rows its
    /// [`App::admit`](zr_core::App::admit) reads or behind another request
    /// of its key, is refused `NotFound` without being admitted, then the
    /// unsubscribe is answered `Unsubscribed`.
    pub fn unsubscribe(&mut self, token: T, key: &[u8]) {
        self.check();
        if let Some(refusal) = &self.stopped {
            let refusal = refusal.clone();
            return self.refuse(token, refusal);
        }
        self.end_parked_subscribes(&token, key);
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
    /// follower has reported. A resume still waiting for a check of the log is
    /// gone at once. Its `Subscribed` still comes out, so that every subscribe
    /// has its one answer, and the driver drops it as it drops anything for a
    /// subscriber that has gone. A subscribe still set aside, for the rows
    /// its [`App::admit`](zr_core::App::admit) reads or behind another
    /// request of its key, is gone at once too, refused `NotFound` for the
    /// same reason.
    pub fn drop_subscription(&mut self, token: &T, key: &[u8]) -> bool {
        self.check();
        // A subscription of the token may be in place as well, with another
        // subscribe of it set aside behind a request of its key.
        let ended = self.end_parked_subscribes(token, key);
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
        self.subs.remove(key, token) || self.mem_subs.remove(key, token) || ended
    }

    /// The next part of a catch-up to hand to a
    /// [`CatchUpFollower`](crate::CatchUpFollower), if there is one. Call
    /// after [`Engine::next_outcome`] has nothing more, and hand each part
    /// over only after everything that came out before it has been
    /// delivered: the `Subscribed` of a catch-up comes out before its first
    /// part, and the subscriber must get it first.
    ///
    /// A part may also be a check of the log that resumes wait on. It hands
    /// nothing to a subscriber, so it may be handed over at once, and checks
    /// come out first. Its token and key are those of the resume that asked
    /// first, and nothing is delivered to them. The follower runs it to its
    /// end whatever becomes of the resumes.
    pub fn take_catch_up(&mut self) -> Option<CatchUp<T>> {
        self.check();
        if let Some(check) = self.pending_checks.pop_front() {
            return Some(CatchUp {
                id: check.id,
                token: check.token,
                key: check.key,
                partition: self.cfg.partition,
                stop: Arc::new(AtomicBool::new(false)),
                part: Part::Check {
                    floor: check.floor,
                    hash: check.hash,
                },
            });
        }
        while let Some(id) = self.starting.pop_front() {
            let assigned = self.assigned;
            let Some(job) = self.jobs.get_mut(id) else {
                continue;
            };
            if job.running {
                continue;
            }
            if job.is_aborting() {
                self.end_catch_up(id, CaughtUp::Stopped);
                continue;
            }
            job.running = true;
            job.parts += 1;
            let history = job.parts == 1;
            job.part_mark = match (history, &job.end_refusal) {
                (true, Some(end)) => job.mark.min(end.lsn),
                (true, None) => job.mark,
                (false, Some(end)) => end.lsn,
                (false, None) => assigned,
            };
            let token = job.token.clone();
            let key = job.key.clone();
            let stop = job.stop.clone();
            let (after, skip, mark) = (job.after, job.skip, job.part_mark);
            let part = if history {
                Part::Log { after, mark, skip }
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
        if id & CHECK_BIT != 0 {
            return self.finish_check(id, how);
        }
        let Some(job) = self.jobs.get_mut(id) else {
            return;
        };
        if !job.running {
            return;
        }
        job.running = false;
        job.sent = job.sent.max(through);
        if how != CaughtUp::Done || job.is_aborting() {
            return self.end_catch_up(id, how);
        }
        job.sent = job.part_mark;
        if job.end_refusal.is_some() {
            return self.finish_ended_catch_up(id);
        }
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
        if let Err(err) = self.core.read_only_fence.check_namespace_mutation() {
            return Err(err.to_refusal());
        }
        if self.change.is_some() {
            let mut refusal = Refusal::overloaded(self.cfg.retry_after_ms);
            refusal.detail =
                "an earlier change of the group's members is on its way to the log".into();
            return Err(refusal);
        }
        if self.waits_state() {
            return Err(self.rebuilding());
        }
        if self.core.is_poisoned() {
            return Err(self.timer_poisoned());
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
        self.core.commit(
            at,
            self.now,
            b"",
            None,
            None,
            b"",
            &[],
            false,
            None,
            None,
            None,
        );
        self.assigned = at;
        self.stats.records += 1;
        if H::AFTER_COMMIT {
            self.commits.push_back(Commit {
                lsn: at,
                key: Vec::new(),
                facts: Vec::new(),
            });
        }
        self.buf_trim.reset_batch();
        self.building_promise = Promise::Durable;
        self.flush_observer_building();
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

    /// Writes a system record ([`zr_core::record`]) of kind `kind` with
    /// `entries`, each a key and the time it ends, zero for a key it
    /// removes, and returns its position. It goes into the batch being
    /// built, as a command's record does, with the engine's time; it is
    /// durable when the records around it are ([`Engine::durable`]).
    ///
    /// To the partition it is a record with no key, no reply and no facts;
    /// its entries go into the partition's system table
    /// ([`Core::system`]), which drops first the entries of its kind that
    /// have ended at its time. The application never sees it.
    ///
    /// Refused, with nothing changed: when the engine has stopped, or is
    /// poisoned and waits to stop ([`Engine::is_poisoned`]); when the
    /// log has no position left; `BadMessage` when the kind is zero, there
    /// is no entry, a key is empty or longer than
    /// [`SYSTEM_KEY_MAX`](zr_core::record::SYSTEM_KEY_MAX), or the entries
    /// are too many for one record; `TooLarge` when the record would leave
    /// more than [`SYSTEM_ENTRIES_MAX`] entries of its kind in force; and
    /// `Overloaded`, with the retry hint, when the batch being built has no
    /// room for it.
    pub fn system(&mut self, kind: u8, entries: &[(&[u8], Timestamp)]) -> Result<Lsn, Refusal> {
        self.check();
        if let Some(refusal) = &self.stopped {
            return Err(refusal.clone());
        }
        if kind != SYSTEM_KIND_READ_ONLY_FENCE
            && let Err(err) = self.core.read_only_fence.check_namespace_mutation()
        {
            return Err(err.to_refusal());
        }
        if self.breach_stop.is_some() {
            return Err(self.timer_poisoned());
        }
        if self.assigned.0 >= u64::MAX - 1 {
            // No record takes the last position there is (D478).
            return Err(Refusal::new(
                RefusalCode::Internal,
                "the log has no position left for another record",
            ));
        }
        let mut record = Vec::new();
        put_system_record(&mut record, self.now, kind, entries)
            .map_err(|e| Refusal::new(RefusalCode::BadMessage, e.to_string()))?;
        if !self.core.system.fits(self.now, kind, entries) {
            return Err(Refusal::new(
                RefusalCode::TooLarge,
                format!(
                    "the record would leave more than {SYSTEM_ENTRIES_MAX} entries of kind {kind} \
                     in force, the most a partition holds"
                ),
            ));
        }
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
        if self.building.len() >= self.cfg.max_batch_records
            || self.building.framed_len() + framed > self.hard
        {
            return Err(Refusal::overloaded(self.cfg.retry_after_ms));
        }
        let lsn = self.assigned.next();
        let view = RecordView::parse(&record).expect("a system record written here reads back");
        let body = view.system.expect("a system record");
        self.core.commit_system(lsn, self.now, &body, false);
        self.building.push(&record);
        self.assigned = lsn;
        self.stats.records += 1;
        if H::AFTER_COMMIT {
            self.commits.push_back(Commit {
                lsn,
                key: Vec::new(),
                facts: Vec::new(),
            });
        }
        Ok(lsn)
    }

    /// Appends an empty record stamped with the engine's current time (no
    /// idempotency key, timer, routing key, reply, or facts) so that an idle
    /// partition's committed log timestamp moves forward for staged-blob
    /// sweeping in a replication group.
    ///
    /// Refused, with nothing changed: when the engine has stopped, or is
    /// poisoned and waits to stop ([`Engine::is_poisoned`]); when the
    /// log has no position left; `TooLarge` when the empty record exceeds the
    /// hard batch byte limit; and `Overloaded`, with the retry hint, when the
    /// batch being built has no room for it.
    /// Cluster-wide monotonic epoch-gated read-only write fence state enforced
    /// by this engine.
    pub fn read_only_fence(&self) -> &ReadOnlyFence {
        &self.core.read_only_fence
    }

    /// Monotonically synchronizes this engine's [`ReadOnlyFence`] with an
    /// authoritative `fence` state.
    /// Does nothing once the engine is stopped.
    pub fn sync_read_only_fence(&mut self, fence: &ReadOnlyFence) {
        self.check();
        if self.stopped.is_none() {
            self.core.sync_read_only_fence(fence);
        }
    }

    /// Writes a durable [`SYSTEM_KIND_READ_ONLY_FENCE`] record fencing this
    /// partition read-only at monotonic `fence_epoch`, expiring any prior fence
    /// entry in [`Core::system`].
    pub fn fence_read_only(&mut self, fence_epoch: u64) -> Result<Lsn, Refusal> {
        self.check();
        if let Some(refusal) = &self.stopped {
            return Err(refusal.clone());
        }
        let mut probe = self.core.read_only_fence.clone();
        probe
            .fence_read_only(fence_epoch)
            .map_err(FenceEpochError::to_refusal)?;
        self.write_read_only_fence_record(true, fence_epoch)
    }

    /// Writes a durable [`SYSTEM_KIND_READ_ONLY_FENCE`] record clearing the
    /// read-only write fence at strictly higher monotonic `new_epoch`.
    pub fn unfence_read_only(&mut self, new_epoch: u64) -> Result<Lsn, Refusal> {
        self.check();
        if let Some(refusal) = &self.stopped {
            return Err(refusal.clone());
        }
        let mut probe = self.core.read_only_fence.clone();
        probe
            .unfence(new_epoch)
            .map_err(FenceEpochError::to_refusal)?;
        self.write_read_only_fence_record(false, new_epoch)
    }

    fn write_read_only_fence_record(&mut self, fenced: bool, epoch: u64) -> Result<Lsn, Refusal> {
        let new_key = encode_read_only_fence_key(fenced, epoch);
        let prev_keys: Vec<Vec<u8>> = self
            .core
            .system
            .entries()
            .filter(|&(kind, key, _)| {
                kind == SYSTEM_KIND_READ_ONLY_FENCE && key != new_key.as_slice()
            })
            .map(|(_, key, _)| key.to_vec())
            .collect();
        let mut entries: Vec<(&[u8], Timestamp)> = Vec::with_capacity(prev_keys.len() + 1);
        for old in &prev_keys {
            entries.push((old.as_slice(), Timestamp(0)));
        }
        entries.push((&new_key, Timestamp(u64::MAX)));
        let lsn = self.system(SYSTEM_KIND_READ_ONLY_FENCE, &entries)?;
        self.building_promise = Promise::Durable;
        Ok(lsn)
    }

    /// Appends an empty record stamped with the engine's current clock so
    /// downstream staged-blob pin followers advance their time horizon on an
    /// otherwise idle partition.
    pub fn stamp(&mut self) -> Result<Lsn, Refusal> {
        self.check();
        if let Some(refusal) = &self.stopped {
            return Err(refusal.clone());
        }
        if let Err(err) = self.core.read_only_fence.check_namespace_mutation() {
            return Err(err.to_refusal());
        }
        if self.breach_stop.is_some() {
            return Err(self.timer_poisoned());
        }
        if self.assigned.0 >= u64::MAX - 1 {
            return Err(Refusal::new(
                RefusalCode::Internal,
                "the log has no position left for another record",
            ));
        }
        let mut record = Vec::with_capacity(20);
        RecordWriter::begin(&mut record, self.now, None, None, b"", b"").finish();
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
        if self.building.len() >= self.cfg.max_batch_records
            || self.building.framed_len() + framed > self.hard
        {
            return Err(Refusal::overloaded(self.cfg.retry_after_ms));
        }
        let lsn = self.assigned.next();
        self.core.commit(
            lsn,
            self.now,
            b"",
            None,
            None,
            b"",
            &[],
            false,
            None,
            None,
            None,
        );
        self.building.push(&record);
        self.assigned = lsn;
        self.stats.records += 1;
        if H::AFTER_COMMIT {
            self.commits.push_back(Commit {
                lsn,
                key: Vec::new(),
                facts: Vec::new(),
            });
        }
        Ok(lsn)
    }

    /// Keeps, from now on, each system record this engine writes, to hand
    /// out once durable with [`Engine::next_system`]. What the partition
    /// held before is in [`Core::system`].
    /// Does nothing once the engine is stopped.
    pub fn watch_system(&mut self) {
        self.check();
        if self.stopped.is_none() {
            self.core.watch_system();
        }
    }

    /// The next system record written since [`Engine::watch_system`], in
    /// the order of the log, once it is durable.
    /// Nothing once the engine is stopped.
    pub fn next_system(&mut self) -> Option<SystemApplied> {
        self.check();
        if self.stopped.is_some() {
            return None;
        }
        self.system_out.extend(self.core.take_system());
        if self.system_out.front()?.lsn <= self.durable {
            self.system_out.pop_front()
        } else {
            None
        }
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
        let progress = self.advance(None);
        self.inside = poisoned;
        progress
    }

    /// Drives the engine one step like [`Engine::tick`], enforcing
    /// [`EngineConfig::timer_budget`] (`max_us_per_tick`, default `200` µs)
    /// against elapsed microseconds sampled from `clock_us_fn` whenever due
    /// timers fire.
    pub fn tick_with_timer_clock(&mut self, mut clock_us_fn: impl FnMut() -> u64) -> bool {
        self.check();
        let poisoned = self.inside;
        self.inside = true;
        let progress = self.advance(Some(&mut clock_us_fn));
        self.inside = poisoned;
        progress
    }

    fn advance(&mut self, mut clock_us_fn: Option<&mut dyn FnMut() -> u64>) -> bool {
        if self.stopped.is_some() {
            return false;
        }
        let mut progress = false;
        while let Some(last) = self.flying.front() {
            let polled = self.log.poll_append();
            if polled.is_some() {
                self.stamp.store(0, Ordering::Relaxed);
            }
            match polled {
                None => break,
                Some(Ok(lsn)) if lsn == last => {
                    self.flying.pop();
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
        let durable = self
            .log
            .durable()
            .min(self.flying.back().unwrap_or(self.settled));
        if durable > self.durable {
            self.durable = durable;
            self.run_after_commit();
            progress = true;
        }
        let timer_limit = self
            .cfg
            .timer_burst
            .min(self.cfg.timer_budget.max_timers_per_tick);
        let mut timer_start_us: Option<u64> = None;
        let mut fired = 0;
        if self.waits_state() {
            // Nothing is decided until the state is taken again: the batch
            // being built goes to the log as it is.
            progress |= self.refuse_parked();
        } else {
            progress |= self.tables_turn();
            fired = self.fire_timers_budgeted(timer_limit, &mut clock_us_fn, &mut timer_start_us);
            progress |= fired > 0;
        }
        if self.flying.is_empty()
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
                    self.flying.push(last);
                    self.gather.began(self.now, records);
                    progress = true;
                }
                Err(e) => {
                    self.failed(e);
                    return true;
                }
            }
        }
        if self.change.is_none()
            && !self.flying.is_full()
            && !self.building.is_empty()
            && !self.hold_back()
        {
            match self
                .log
                .begin_append_with(&self.building, self.building_promise)
            {
                Ok(()) => {
                    self.flying.push(self.assigned);
                    let records = self.building.len();
                    let bytes = self.building.byte_len();
                    self.gather.began(self.now, records);
                    self.finish_batch(records, bytes);
                    progress = true;
                    // The due timers that found no room lead the batch begun
                    // now, which is empty: no command goes ahead of them.
                    // Those that do not fit beside the ones ahead of them
                    // lead the batch after this one.
                    self.fire_timers_budgeted(
                        timer_limit.saturating_sub(fired),
                        &mut clock_us_fn,
                        &mut timer_start_us,
                    );
                    // A request set aside because its record did not fit the
                    // batch now has a new one, behind those timers.
                    self.reruns();
                }
                Err(LogError::Busy) if !self.flying.is_empty() => {}
                Err(e) => {
                    self.failed(e);
                    return true;
                }
            }
        }
        progress | self.stop_after_breach()
    }

    /// How many outcomes the engine holds, waiting or ready to come out:
    /// answers, items for subscribers and notices. A request set aside for
    /// its loads counts as one, its answer still to come; so does a timer's
    /// command set aside, which is answered to no one, until it is decided.
    pub fn held(&self) -> usize {
        self.ready.len()
            + self.at_settled.len()
            + self.at_durable.len()
            + self.wait_durable_len
            + self.tables.as_ref().map_or(0, |t| t.park.len())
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
                        refusal: Box::new(refusal.clone()),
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
                    refusal: Box::new(refusal.clone()),
                },
            );
        }
        self.starting.clear();
    }

    /// The next outcome that may be released, with the token it is for.
    ///
    /// A refusal decided without resting on undurable state (a full queue, a
    /// stopped engine, a bound on subscriptions) and the reply to a repeat
    /// whose original command is already durable, which reveals only durable
    /// facts, are not held behind the sync barrier and come out ahead of
    /// whatever waits for the log. Everything else comes out in the order it
    /// was produced; under [`Durability::Strict`], none of it before every
    /// record decided before it is durable, or, for an answer to a request
    /// made with [`Promise::Replicated`] and for every item of a subscription
    /// made so, where the log's appends complete ([`Engine::settled`]). A
    /// resume that waits for a check of the log (see
    /// [`Engine::subscribe_after`]) joins that order when the check is
    /// reported, so replies to later requests can come out before its
    /// `Subscribed`. Refusals resting on undurable state or on the `assigned`
    /// LSN — `no_such_position` on `query`, `subscribe`, or `wait_durable`,
    /// post-`decide` record or timer limit refusals, `App::admit` refusals,
    /// and panics in `App::query` or `App::admit` — wait for preceding records
    /// to settle and become `Stopped` (or `NotLeader` on step-down) if that
    /// write or sync fails.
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
                    .map(|h| (h.seq, 0u8));
                let durable_q = self
                    .at_durable
                    .front()
                    .filter(|h| stopped || h.gate <= durable)
                    .map(|h| (h.seq, 1u8));
                let waited = self
                    .at_wait_durable
                    .first_key_value()
                    .filter(|&(&gate, _)| stopped || gate <= durable)
                    .and_then(|(_, q)| q.front())
                    .map(|h| (h.seq, 2u8));
                match [settled, durable_q, waited].into_iter().flatten().min() {
                    Some((_, 0)) => self.at_settled.pop_front()?,
                    Some((_, 1)) => self.at_durable.pop_front()?,
                    Some((_, 2)) => self.pop_wait_durable()?,
                    _ => return None,
                }
            }
        };
        match held.class {
            Class::Request => self.waiting -= 1,
            Class::Push => self.pushes -= 1,
            Class::Notice | Class::EndNotice(_) => {}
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
        // An engine that is to stop once its batch is durable takes nothing
        // more to add to it.
        let full = !self.can_accept() || self.breach_stop.is_some();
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

    /// Every subscription to `key`, in place or catching up.
    fn key_subscriptions(&self, key: &[u8]) -> usize {
        self.subs.key_len(key) + self.mem_subs.key_len(key) + self.jobs.key_len(key)
    }

    fn key_sub_limit_refusal(&self) -> Refusal {
        let mut refusal = Refusal::overloaded(self.cfg.retry_after_ms);
        refusal.detail = format!(
            "the key is at its bound max_subscriptions_per_key ({})",
            self.cfg.max_subscriptions_per_key
        );
        refusal
    }

    fn timer_limits(&self) -> TimerLimits {
        TimerLimits {
            max_timers: self.cfg.max_timers,
            max_bytes: self.cfg.max_timer_bytes,
        }
    }

    fn finish_batch(&mut self, records: usize, batch_bytes: usize) {
        self.flush_observer_building();
        self.building.clear();
        self.building_promise = Promise::Durable;
        let total = self.buffer_bytes();
        if let Some((tb, te, tr, ty)) = self.buf_trim.on_flush(
            records,
            batch_bytes,
            total,
            self.cfg.buffer_keep_bytes,
            self.cfg.buffer_shrink_turns,
        ) {
            if self.building.capacity() > tb {
                self.building.shrink_to(tb);
            }
            if self.encoded.capacity() > te {
                self.encoded.clear();
                self.encoded.shrink_to(te);
            }
            if self.reply.capacity() > tr {
                self.reply.clear();
                self.reply.shrink_to(tr);
            }
            if self.last_lsn < self.assigned {
                self.last_lsn = Lsn::ZERO;
                self.last_items.clear();
                self.last_items.shrink_to(0);
            }
            if self.publish_buf.bytes_capacity() > ty {
                if self.last_lsn == self.assigned && !self.last_items.is_empty() {
                    let publish_buf = &self.publish_buf;
                    for (_, _, cached) in &mut self.last_items {
                        if let CachedPublishBody::Span(idx) = *cached {
                            let raw: &[u8] = publish_buf.get(idx).map_or(&[], |(_, b)| b);
                            *cached = CachedPublishBody::Shared(Bytes::copy_from_slice(raw));
                        }
                    }
                }
                self.publish_buf.shrink_bytes_to(ty);
            }
        } else if self.last_lsn < self.assigned && !self.last_items.is_empty() {
            self.last_lsn = Lsn::ZERO;
            self.last_items.clear();
        }
    }

    /// The point the subscription of `token` to `key` was made at, if there
    /// is one, in place or catching up.
    fn point_of_subscription(&self, token: &T, key: &[u8]) -> Option<Point> {
        if self.subs.contains(key, token) {
            Some(Point::Durable)
        } else if self.mem_subs.contains(key, token) {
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

    /// The engine's only caller of [`Jobs::remove`]. If the job was still
    /// waiting on a floor check, it leaves the check's waiting list and its
    /// unqueued `Subscribed` (giving back the asked mark and run) enters its
    /// held queue as `Class::Request`, reusing the `waiting` slot taken at
    /// subscribe.
    fn remove_job(&mut self, id: u64) -> Option<Job<T>> {
        let at = self.point_of_job(id);
        if let Some(pos) = self.mem_jobs.iter().position(|&j| j == id) {
            self.mem_jobs.swap_remove(pos);
        }
        let mut job = self.jobs.remove(id)?;
        if let Some(asked) = job.check.take() {
            if let Some(tok) = asked.run {
                self.memo.leave_waiter((tok.floor, tok.hash), id);
            }
            self.push_held(
                at,
                job.gate,
                Class::Request,
                job.token.clone(),
                Outcome::Subscribed { mark: *asked },
            );
        }
        Some(job)
    }

    /// Settles a follower floor-hash check report and answers every resume
    /// still waiting on that floor. Reports for unknown check ids (e.g. after
    /// `stop_as` cleared the memo) are silently dropped.
    fn finish_check(&mut self, check_id: u64, how: CaughtUp) {
        let Some(entry) = self.memo.finish(check_id) else {
            return;
        };
        match how {
            CaughtUp::Done => self.memo.record_settled(entry.key, true),
            CaughtUp::Differs => self.memo.record_settled(entry.key, false),
            // Could not read: leave out of the memo so a later resume may retry.
            CaughtUp::Released | CaughtUp::Damaged(_) | CaughtUp::Stopped => {}
        }
        let holds = how == CaughtUp::Done;
        let partition = self.cfg.partition;
        let first = self.log.first();
        let floor = self.run_floor();
        for job_id in entry.waiters {
            let at = self.point_of_job(job_id);
            if !holds {
                let Some(job) = self.remove_job(job_id) else {
                    continue;
                };
                self.stats.lagged += 1;
                self.push_held(
                    at,
                    job.gate,
                    Class::Notice,
                    job.token,
                    Outcome::Lagged {
                        key: job.key,
                        position: Position {
                            partition,
                            lsn: floor,
                        },
                    },
                );
                continue;
            }
            let Some(job) = self.jobs.get_mut(job_id) else {
                continue;
            };
            let Some(asked_ref) = job.check.as_deref() else {
                continue;
            };
            let asked_lsn = asked_ref.lsn();
            let first_needed = if job.skip.is_some() {
                asked_lsn
            } else {
                Lsn(asked_lsn.0.saturating_add(1))
            };
            let job_mark = job.mark;
            let job_gate = job.gate;
            if asked_lsn > job_mark {
                // Exact row-4 answer for P > A: refuse no-such-position,
                // taking `check` first so `remove_job` does not emit `Subscribed`.
                let _ = job.check.take();
                let Some(job) = self.remove_job(job_id) else {
                    continue;
                };
                self.stats.refused += 1;
                self.push_held(
                    at,
                    job_gate,
                    Class::Request,
                    job.token,
                    Outcome::Refused(Refusal::no_such_position()),
                );
            } else if first_needed < first {
                // Released while checking (or before): Subscribed with asked
                // mark & run, then immediate Lagged at `first`.
                let Some(job) = self.remove_job(job_id) else {
                    continue;
                };
                self.stats.lagged += 1;
                self.push_held(
                    at,
                    job_gate,
                    Class::Notice,
                    job.token,
                    Outcome::Lagged {
                        key: job.key,
                        position: Position {
                            partition,
                            lsn: first,
                        },
                    },
                );
            } else {
                let asked = job.check.take().expect("checked above");
                let token = job.token.clone();
                let reply_mark = Mark::new(asked.place, self.run);
                self.push_held(
                    at,
                    job_gate,
                    Class::CatchUp(job_id),
                    token,
                    Outcome::Subscribed { mark: reply_mark },
                );
            }
        }
    }

    fn no_room(&self) -> Option<Refusal> {
        if let Some(refusal) = &self.stopped {
            return Some(refusal.clone());
        }
        if self.waiting >= self.cfg.max_waiting {
            return Some(Refusal::overloaded(self.cfg.retry_after_ms));
        }
        if self.waits_state() {
            return Some(self.rebuilding());
        }
        if self.core.is_poisoned() {
            return Some(self.timer_poisoned());
        }
        None
    }

    fn timer_poisoned(&self) -> Refusal {
        Refusal::new(
            RefusalCode::Stopped,
            self.breach_stop.as_deref().unwrap_or(
                "the partition state was left incomplete after an undeclared timer limit breach",
            ),
        )
    }

    /// What a request is refused with while the engine waits for a copy of
    /// its state after a breach.
    fn rebuilding(&self) -> Refusal {
        let mut refusal = Refusal::overloaded(self.cfg.retry_after_ms);
        refusal.detail = "a record broke a limit of one record, and the partition takes its state \
             again from its standby"
            .into();
        refusal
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

    /// Holds a `wait_durable` outcome in the dedicated `gate`-ordered map until
    /// `self.durable` reaches `gate` (`O(log N)` insert, FIFO per gate).
    fn hold_wait_durable(&mut self, gate: Lsn, token: T, outcome: Outcome<A>) {
        let seq = self.seq;
        self.seq += 1;
        self.waiting += 1;
        self.taken += 1;
        self.wait_durable_len += 1;
        self.at_wait_durable
            .entry(gate)
            .or_default()
            .push_back(Held {
                gate,
                seq,
                class: Class::Request,
                token,
                outcome,
            });
    }

    fn pop_wait_durable(&mut self) -> Option<Held<A, T>> {
        let mut entry = self.at_wait_durable.first_entry()?;
        let held = entry.get_mut().pop_front()?;
        if entry.get().is_empty() {
            entry.remove();
        }
        self.wait_durable_len -= 1;
        Some(held)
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
        idem: Option<IdemPlace>,
        timer: Option<u64>,
        tenant: &[u8],
        envelope: Option<&CausalEnvelope>,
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
        // Check declared timer changes before encoding a byte or touching state.
        let timer_limits = self.timer_limits();
        self.timer_plan.clear();
        for fact in &self.facts {
            self.core.app.apply_timers(fact, key, &mut self.timer_plan);
        }
        if let Some(err) = self
            .core
            .timers
            .check_plan(timer, &self.timer_plan, timer_limits)
        {
            self.stats.timer_refusals += 1;
            let cause = match err {
                TimerLimitError::Count { .. } => Cause::TimerCount,
                TimerLimitError::Bytes { .. } => Cause::Record,
            };
            return Err((cause, err.refusal(self.cfg.retry_after_ms)));
        }
        // Check a strict lower bound on the framed record size before copying
        // the key or reply or encoding any fact.
        let env_len = envelope.map_or(0, CausalEnvelope::encoded_len);
        let min_head = BARE_RECORD
            .saturating_add(env_len)
            .saturating_add(if idem.is_some() { 16 } else { 0 })
            .saturating_add(if idem.is_some() && self.cfg.idem_scope {
                self.scope.len().saturating_add(1)
            } else {
                0
            })
            .saturating_add(if timer.is_some() { 8 } else { 0 })
            .saturating_add(key.len())
            .saturating_add(self.reply.len());
        let least = min_head.saturating_add(self.facts.len().saturating_mul(4));
        if least > self.hard {
            return Err((Cause::Record, too_large(least, self.hard)));
        }
        // The record is written straight into the batch being built, after
        // the records already there, and taken out again if it is refused.
        let start = self.building.byte_len();
        let hard = self.hard;
        let mut over = None;
        let mut peak_encoded = 0usize;
        // Where the facts are in the record, for a print of the command.
        let (mut from, mut to) = (usize::MAX, 0);
        let scoped = idem.map(|place| (place.key(), &self.scope[..]));
        let (idem_scope, now, reply) = (self.cfg.idem_scope, self.now, &self.reply[..]);
        let codec_ctx = CodecCtx::new(
            self.cfg.partition,
            key,
            Position {
                partition: self.cfg.partition,
                lsn: self.assigned.next(),
            },
        );
        let (facts, app, encoded) = (&self.facts, &self.core.app, &mut self.encoded);
        let mut used = min_head - 4;
        self.building.push_with(|out| {
            if let Some(env) = envelope {
                env.encode(out);
            }
            let mut writer = match scoped {
                Some(_) if idem_scope => {
                    RecordWriter::begin_scoped(out, now, scoped, timer, key, reply)
                }
                _ => RecordWriter::begin(out, now, idem.map(IdemPlace::key), timer, key, reply),
            };
            // Each fact is encoded into a buffer of its own, emptied first,
            // and only then appended to the record. Whatever the encoder does
            // to the buffer it is handed, it reaches no byte of the batch: an
            // encoder written as if its buffer were empty is right, and none
            // can cut or overwrite the facts before its own, the record's head
            // or the records before it. Stop before encoding another fact once
            // the remaining length prefixes alone cannot fit, and never append
            // a fact that would push the record past what one append holds.
            let fact_count = facts.len() as u32;
            for (i, fact) in facts.iter().enumerate() {
                let remaining_tags = (facts.len() - i).saturating_mul(4);
                let floor = used.saturating_add(remaining_tags).saturating_add(4);
                if floor > hard {
                    over = Some(floor);
                    break;
                }
                encoded.clear();
                let fact_ctx = codec_ctx.with_fact_position(i as u32, fact_count);
                app.encode_fact(fact, &fact_ctx, encoded);
                let encoded = &encoded[..];
                if encoded.len() > peak_encoded {
                    peak_encoded = encoded.len();
                }
                let after_tags = (facts.len() - i - 1).saturating_mul(4);
                writer.fact(|out| {
                    // The record so far holds the fact's length already, and
                    // finishing the record adds nothing to it.
                    let framed = (out.len() - start)
                        .saturating_add(encoded.len())
                        .saturating_add(after_tags)
                        .saturating_add(4);
                    if framed > hard {
                        over = Some(framed);
                    } else {
                        from = from.min(out.len() - start);
                        out.extend_from_slice(encoded);
                        to = out.len() - start;
                        used = to;
                    }
                });
                if over.is_some() {
                    break;
                }
            }
            writer.finish();
        });
        self.buf_trim.note_encoded(peak_encoded);
        if self.encoded.capacity() > ENCODED_KEEP {
            // The room of one rare large fact is not kept for every record
            // after it; the bound's room is, so that the facts near the bound
            // after it find theirs.
            self.encoded.clear();
            self.encoded.shrink_to(ENCODED_KEEP);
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
            self.wanted = u32::try_from(framed).unwrap_or(u32::MAX);
            return Err((Cause::Room, Refusal::overloaded(self.cfg.retry_after_ms)));
        }
        let lsn = self.assigned.next();
        self.sub_ends.clear();
        if self.tables.is_none() {
            let scoped = idem.map(|place| (place, self.cfg.idem_scope.then_some(&self.scope[..])));
            if let Some(breach) = self.core.commit(
                lsn,
                self.now,
                key,
                scoped,
                timer,
                &self.reply,
                &self.facts,
                false,
                None,
                Some(timer_limits),
                Some(&mut self.sub_ends),
            ) {
                self.sub_ends.clear();
                self.building.pop();
                self.stats.timer_refusals += 1;
                // `apply` changed the state before the limit was met, and
                // there is no copy to take it again from: the engine stops
                // once what it wrote before is durable (D610).
                if self.breach_stop.is_none() {
                    self.breach_stop = Some(format!(
                        "a record's apply set timers that App::apply_timers did not declare, \
                         and the state holds part of the record: {}",
                        breach.detail()
                    ));
                }
                return Err((Cause::Limit, breach.refusal(self.cfg.retry_after_ms)));
            }
        } else if let Err(refused) = self.apply_tables(lsn, key, idem, timer, (from, to), tenant) {
            // Nothing of the record is kept.
            self.sub_ends.clear();
            self.building.pop();
            return Err(refused);
        }
        self.assigned = lsn;
        self.stats.records += 1;
        Ok(lsn)
    }

    /// Applies a record of an application with tables, the last in the
    /// batch being built, whose facts as encoded are its bytes `from..to`:
    /// writes are counted against the limits of one record, and inside the
    /// minute after a breach held aside until `apply` returns. A breach is
    /// refused `TooLarge`, and nothing of the record is kept: the engine
    /// waits for a copy of the state (DX28219, DX28255).
    fn apply_tables(
        &mut self,
        lsn: Lsn,
        key: &[u8],
        idem: Option<IdemPlace>,
        timer: Option<u64>,
        (from, to): (usize, usize),
        tenant: &[u8],
    ) -> Result<(), (Cause, Refusal)> {
        let now = self.now;
        let scope = self.cfg.idem_scope.then_some(&self.scope[..]);
        let scoped = idem.map(|place| (place, scope));
        let record = self.building.get(self.building.len() - 1);
        let facts = record.get(from..to).unwrap_or_default();
        let t = self.tables.as_deref_mut().expect(TABLES);
        if timer.is_none()
            && scoped.is_none()
            && t.breaches.live(now)
            && let Some(breach) = t.breaches.repeat(Breaches::print(key, facts, b""), now)
        {
            // A repeat of a command that broke a limit within the minute,
            // known by its facts: refused before anything of it is applied.
            // One with an idempotency key was refused before it ran.
            return Err((Cause::Record, repeat_refusal(breach)));
        }
        let window = t.breaches.in_window(now);
        let Tables {
            table,
            overlay,
            held_timers,
            named,
            ..
        } = t;
        // What the facts named, counted when the run was checked for
        // misses, just before this.
        let named = named.borrow();
        let core = &mut self.core;
        let sub_ends = &mut self.sub_ends;
        let (reply, facts_of) = (&self.reply, &self.facts);
        let timer_limits = TimerLimits {
            max_timers: self.cfg.max_timers,
            max_bytes: self.cfg.max_timer_bytes,
        };
        core.tally.reset();
        let mut count = 0;
        let ran = catch_unwind(AssertUnwindSafe(|| {
            if window {
                let mut holding = Holding {
                    overlay: &mut *overlay,
                    table: &*table,
                };
                let writing = Writing {
                    store: &mut holding,
                    held: Some(&mut *held_timers),
                    named: Some(&named),
                };
                core.commit(
                    lsn,
                    now,
                    key,
                    scoped,
                    timer,
                    reply,
                    facts_of,
                    false,
                    Some(writing),
                    Some(timer_limits),
                    Some(sub_ends),
                )
            } else {
                let mut writes = Writes {
                    table: &mut *table,
                    lsn,
                    count: 0,
                };
                let writing = Writing {
                    store: &mut writes,
                    held: None,
                    named: Some(&named),
                };
                let breach = core.commit(
                    lsn,
                    now,
                    key,
                    scoped,
                    timer,
                    reply,
                    facts_of,
                    false,
                    Some(writing),
                    Some(timer_limits),
                    Some(sub_ends),
                );
                count = writes.count;
                breach
            }
        }));
        drop(named);
        let breach = match ran {
            Ok(breach) => breach,
            // A panic of the application after a limit was broken is part
            // of the breach: the facts after it may well have found what
            // they expected missing (DX28219, step 2).
            Err(panic) => match self.core.tally.breach {
                Some(breach) => Some(breach),
                None => {
                    self.sub_ends.clear();
                    resume_unwind(panic);
                }
            },
        };
        let t = self.tables.as_deref_mut().expect(TABLES);
        let Some(breach) = breach else {
            if window {
                // `apply` returned with no breach: what it held aside is
                // written as it would have been.
                let mut writes = Writes {
                    table: &mut t.table,
                    lsn,
                    count: 0,
                };
                t.overlay.release(&mut writes);
                count = writes.count;
                self.core.release_timers(&mut t.held_timers);
            }
            t.last_writes += count;
            if let Some(id) = timer
                && !self.timer_retries.is_empty()
            {
                self.timer_retries.remove(&id);
            }
            return Ok(());
        };
        t.overlay.clear();
        t.held_timers.clear();
        // The print of the command: its idempotency key, or its facts. A
        // timer's record and a transient overload breach (timer count) have
        // none so callers can retry once timers drain.
        let print = if breach.code() == RefusalCode::Overloaded {
            None
        } else {
            match (timer, scoped) {
                (Some(_), _) => None,
                (None, Some((place, _))) => Some(Breaches::print(
                    key,
                    &place.key().0.to_le_bytes(),
                    &self.scope,
                )),
                (None, None) => Some(Breaches::print(
                    key,
                    self.building
                        .get(self.building.len() - 1)
                        .get(from..to)
                        .unwrap_or_default(),
                    b"",
                )),
            }
        };
        t.breaches.record(print, breach, tenant, now);
        self.stats.limit_breaches += 1;
        if breach.is_timer() {
            self.stats.timer_refusals += 1;
        }
        t.wait = Some(if window {
            // Only `State` may hold anything of the record.
            Wait::State
        } else {
            // `apply` wrote into the table and the timers: the engine is
            // built again, its table cold.
            self.stats.limit_rebuilds += 1;
            Wait::Rebuild
        });
        Err((Cause::Limit, breach.refusal(self.cfg.retry_after_ms)))
    }

    /// Queues, for each matching subscriber, every valid `(topic, body)` pair
    /// the application publishes for the facts just recorded under `key`.
    fn publish(&mut self, key: &[u8], position: Position) {
        if (self.subs.len() | self.mem_subs.len() | self.jobs.len()) == 0 {
            if self.last_lsn != Lsn::ZERO {
                self.last_lsn = Lsn::ZERO;
                self.last_items.clear();
            }
            return;
        }
        self.last_lsn = position.lsn;
        self.last_items.clear();
        let rule = self.cfg.partition_rule;
        let key_pk = rule.placement_key(key);
        let facts = std::mem::take(&mut self.facts);
        let mut publish_buf = std::mem::take(&mut self.publish_buf);
        publish_buf.clear();
        let mut any_lagged = false;
        for (idx, fact) in facts.iter().enumerate() {
            let fact_id = Fact::index(idx as u32);
            let span_start = publish_buf.len();
            let byte_start = publish_buf.bytes_len();
            let mut out = Publish::with_limits(
                &mut publish_buf,
                span_start.saturating_add(Publish::DEFAULT_MAX_ITEMS),
                byte_start.saturating_add(Publish::DEFAULT_MAX_BYTES),
            );
            self.core.app.publish(key, fact, &mut out);
            if publish_buf.len() == span_start {
                continue;
            }
            let place = Place::new(position, fact_id);
            for span_idx in span_start..publish_buf.len() {
                let Some((topic, raw)) = publish_buf.get(span_idx) else {
                    continue;
                };
                if !same_placement_key(rule, key_pk, key, topic) {
                    self.stats.publish_topic_mismatches =
                        self.stats.publish_topic_mismatches.saturating_add(1);
                    continue;
                }
                let mut body = None;
                let (matched_topic, lagged) =
                    self.deliver_to_subscribers(topic, place, &mut body, raw);
                if lagged {
                    any_lagged = true;
                }
                let cache_topic = matched_topic.or_else(|| {
                    if any_lagged {
                        self.last_items
                            .iter()
                            .find_map(|(t, _, _)| (t.as_ref() == topic).then(|| t.clone()))
                    } else {
                        None
                    }
                });
                if let Some(topic_bytes) = cache_topic {
                    let cached = match body {
                        Some(shared) => CachedPublishBody::Shared(shared),
                        None => CachedPublishBody::Span(span_idx),
                    };
                    self.last_items.push((topic_bytes, fact_id, cached));
                }
            }
        }
        if !publish_buf.is_empty() {
            self.buf_trim.note_body(publish_buf.bytes_len());
        }
        self.publish_buf = publish_buf;
        self.facts = facts;
    }

    /// Queues `body` for every subscriber of `key`, and parks it for every
    /// subscription to `key` that is catching up. Who gets it is settled
    /// here, at the moment it is produced. A subscriber there is no room for
    /// is told it lagged and removed.
    fn push_to_subscribers(&mut self, key: &[u8], place: Place, body: Bytes) {
        let mut slot = Some(body);
        let _ = self.deliver_to_subscribers(key, place, &mut slot, &[]);
    }

    /// Delivers `body` (materializing it lazily from `raw` on first matching
    /// subscriber or catch-up job) to every live subscriber and active catch-up
    /// of `key`. Returns an existing `Bytes` copy of `key` when any matched,
    /// together with whether any subscriber or catch-up lagged.
    fn deliver_to_subscribers(
        &mut self,
        key: &[u8],
        place: Place,
        body: &mut Option<Bytes>,
        raw: &[u8],
    ) -> (Option<Bytes>, bool) {
        let gate = self.gate();
        let mut matched_topic: Option<Bytes> = None;
        let mut lagged = false;
        let has_job = self.jobs.has_key(key);
        if has_job {
            let shared = body.get_or_insert_with(|| Bytes::copy_from_slice(raw));
            let mut over = std::mem::take(&mut self.over);
            self.jobs.park(
                key,
                gate,
                place,
                shared,
                self.cfg.max_parked,
                self.cfg.max_parked_bytes,
                &mut over,
            );
            if !over.is_empty() {
                lagged = true;
            }
            for id in over.drain(..) {
                self.lag_catch_up(id);
            }
            self.over = over;
        }
        let has_settled = self.mem_subs.key_len(key) > 0;
        // Each subscription's items wait at the point it was made at.
        for at in [Point::Durable, Point::Settled] {
            let subs = match at {
                Point::Durable => &self.subs,
                Point::Settled => &self.mem_subs,
            };
            let Some((topic, sub)) = subs.get(key) else {
                continue;
            };
            let topic = topic.clone();
            if matched_topic.is_none() {
                matched_topic = Some(topic.clone());
            }
            let more_after_table = at == Point::Durable && has_settled;
            let sub_len = sub.len();
            for (i, (token, _)) in sub.iter().enumerate() {
                if self.pushes >= self.cfg.max_pushes {
                    self.lagging.push(token.clone());
                    continue;
                }
                let is_last_recipient = i + 1 == sub_len && !more_after_table;
                let item_body = if is_last_recipient {
                    body.take().unwrap_or_else(|| Bytes::copy_from_slice(raw))
                } else {
                    body.get_or_insert_with(|| Bytes::copy_from_slice(raw))
                        .clone()
                };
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
                        place,
                        body: item_body,
                    },
                });
            }
            while let Some(token) = self.lagging.pop() {
                if self.subs_at(at).remove(key, &token) {
                    lagged = true;
                    self.stats.lagged += 1;
                    self.push_held(
                        at,
                        gate,
                        Class::Notice,
                        token,
                        Outcome::Lagged {
                            key: topic.clone(),
                            position: place.position(),
                        },
                    );
                }
            }
        }
        if has_job && matched_topic.is_none() {
            matched_topic = Some(Bytes::copy_from_slice(key));
        }
        (matched_topic, lagged)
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
    /// behind or its history is gone, `Ended` with `Damaged` if the log is
    /// damaged where its history is, and `Unsubscribed` for each unsubscribe
    /// that waited (D276, D277).
    fn end_catch_up(&mut self, id: u64, how: CaughtUp) {
        let at = self.point_of_job(id);
        let Some(job) = self.remove_job(id) else {
            return;
        };
        let gate = self.gate();
        let released = how == CaughtUp::Released;
        if let CaughtUp::Damaged(damaged) = how
            && !job.dropped
            && !job.lagged
            && job.unsubscribes == 0
        {
            // Not `Lagged`: its history was not let go, and a resume from
            // where it got to meets the same damage, which this names.
            self.stats.catch_up_damaged += 1;
            self.push_held(
                at,
                gate,
                Class::Notice,
                job.token.clone(),
                Outcome::Ended {
                    key: job.key.clone(),
                    refusal: Box::new(Refusal::damaged(
                        damaged,
                        "the log cannot read back or decode a record this subscription needs",
                    )),
                },
            );
        }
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
                    place: parked.place,
                    body: parked.body,
                },
            );
        }
        self.subs_at(at)
            .add_with_caller(&job.key, job.token, job.gate, job.caller);
    }

    /// Finishes a catch-up sealed by an application-requested end: drains every
    /// parked item up to `EndAt::lsn` inline when small enough and push budget
    /// allows, otherwise schedules one final `Part::Items` drain pass before
    /// emitting `Outcome::Ended` (without ever joining live `Subs`).
    fn finish_ended_catch_up(&mut self, id: u64) {
        let Some(parked_len) = self.jobs.get_mut(id).map(|job| job.parked.len()) else {
            return;
        };
        let can_inline = parked_len == 0
            || (parked_len <= SPLICE_MAX && self.pushes + parked_len <= self.cfg.max_pushes);
        if !can_inline {
            // `job.is_ending()` prevents any new item from being parked, so one
            // `Part::Items` pass empties `job.parked` completely.
            self.starting.push_back(id);
            return;
        }
        let at = self.point_of_job(id);
        let Some(job) = self.remove_job(id) else {
            return;
        };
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
                    place: parked.place,
                    body: parked.body,
                },
            );
        }
        if let Some(end) = job.end_refusal {
            self.push_held(
                at,
                end.gate,
                Class::EndNotice(job.gate),
                job.token,
                Outcome::Ended {
                    key: job.key,
                    refusal: Box::new(end.refusal),
                },
            );
        }
    }

    /// Applies primary-only subscription end requests collected while applying
    /// `lsn`, immediately after `publish` emits all items of record `lsn`.
    fn apply_subscription_ends(&mut self, lsn: Lsn) {
        if self.sub_ends.is_empty() {
            return;
        }
        let mut ends = std::mem::take(&mut self.sub_ends);
        let gate = self.gate();
        let rule = self.cfg.partition_rule;
        for end in ends.drain(..) {
            let caller = end.caller.as_deref();
            for at in [Point::Settled, Point::Durable] {
                let removed = self.subs_at(at).remove_matching(&end.placement_key, caller);
                for (key, token, sub_gate) in removed {
                    self.push_held(
                        at,
                        gate,
                        Class::EndNotice(sub_gate),
                        token,
                        Outcome::Ended {
                            key,
                            refusal: Box::new(end.refusal.clone()),
                        },
                    );
                }
            }
            for id in self.jobs.matching_ids(rule, &end.placement_key) {
                let Some(job) = self.jobs.get_mut(id) else {
                    continue;
                };
                if job.is_aborting() || job.end_refusal.is_some() {
                    continue;
                }
                if let Some(want) = caller
                    && job.caller.as_deref() != Some(want)
                {
                    continue;
                }
                job.end_refusal = Some(EndAt {
                    lsn,
                    gate,
                    refusal: end.refusal.clone(),
                });
            }
        }
        if ends.capacity() > 64 {
            ends.shrink_to(64);
        }
        self.sub_ends = ends;
    }

    fn stage_observer_delta(&mut self, lsn: Lsn, _key: &[u8], envelope: Option<CausalEnvelope>) {
        if self.observer.is_none() || self.building.is_empty() {
            return;
        }
        self.observer_building.push(StagedObserverRecord {
            lsn,
            record_idx: self.building.len() - 1,
            envelope,
        });
    }

    fn flush_observer_building(&mut self) {
        if self.observer_building.is_empty() {
            return;
        }
        if self.observer.is_none() || self.building.is_empty() {
            self.observer_building.clear();
            return;
        }
        let batch_bytes = Bytes::copy_from_slice(self.building.as_bytes());
        let len = self.building.len();
        for staged in self.observer_building.drain(..) {
            if staged.record_idx < len {
                let range = self.building.range(staged.record_idx);
                self.observer_pending.push_back(PendingObserverRecord {
                    lsn: staged.lsn,
                    record_bytes: batch_bytes.slice(range),
                    envelope: staged.envelope,
                });
            }
        }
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
        if let Some(observer) = &self.observer {
            let partition = self.cfg.partition;
            let default_ns = self.observer_default_namespace;
            let fallback_node_id = self
                .observer_node_id
                .unwrap_or_else(|| u64::from(partition));
            let has_decryptor = self.observer_decryptor.is_some();
            while self
                .observer_pending
                .front()
                .is_some_and(|p| p.lsn <= self.durable)
            {
                if let Some(pending) = self.observer_pending.pop_front() {
                    if !is_live_observable_record(&pending.record_bytes, has_decryptor) {
                        continue;
                    }
                    if let Some(producer) = &mut self.observer_producer {
                        let raw = RawCommittedRecord {
                            partition,
                            lsn: pending.lsn,
                            default_namespace: default_ns,
                            fallback_node_id,
                            record_bytes: pending.record_bytes,
                            envelope: pending.envelope,
                            decryptor: self.observer_decryptor.clone(),
                        };
                        let _ = producer.push_raw(raw);
                        continue;
                    }
                    if observer.try_drop_if_full(partition, pending.lsn.0) {
                        continue;
                    }
                    let raw = RawCommittedRecord {
                        partition,
                        lsn: pending.lsn,
                        default_namespace: default_ns,
                        fallback_node_id,
                        record_bytes: pending.record_bytes,
                        envelope: pending.envelope,
                        decryptor: self.observer_decryptor.clone(),
                    };
                    let raw = match observer.try_push_raw(raw) {
                        Ok(_) => continue,
                        Err(raw) => raw,
                    };
                    if let Ok(Some(delta)) = build_committed_delta(
                        raw.lsn,
                        raw.partition,
                        raw.default_namespace,
                        raw.fallback_node_id,
                        raw.record_bytes,
                        raw.envelope,
                        raw.decryptor.as_deref(),
                    ) {
                        observer.on_event(ObserverEvent::Delta(delta));
                    }
                }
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
        let mut no_clock: Option<&mut dyn FnMut() -> u64> = None;
        let mut no_start = None;
        self.fire_timers_budgeted(budget, &mut no_clock, &mut no_start)
    }

    fn fire_timers_budgeted(
        &mut self,
        budget: usize,
        clock_us_fn: &mut Option<&mut dyn FnMut() -> u64>,
        timer_start_us: &mut Option<u64>,
    ) -> usize {
        self.core.timers.prepare_due(self.now);
        if self.core.read_only_fence.is_fenced() {
            if self.due_timer().is_some() {
                let _ = self.core.read_only_fence.check_timer_commit();
            }
            return 0;
        }
        let mut fired = 0;
        let max_us = self.cfg.timer_budget.max_us_per_tick;
        while fired < budget
            && self.batch_has_room()
            && !self.waits_state()
            && !self.core.is_poisoned()
        {
            self.core.timers.prepare_due(self.now);
            let Some(timer) = self.due_timer().cloned() else {
                break;
            };
            if let Some(clock) = clock_us_fn.as_mut() {
                let now_us = (**clock)();
                let start = *timer_start_us.get_or_insert(now_us);
                if now_us.saturating_sub(start) >= max_us {
                    break;
                }
            }
            self.facts.clear();
            self.reply.clear();
            if self.tables.is_some() {
                // Its command is a request as any other: behind its key's
                // chain, with the room made first, and set aside if its run
                // misses (4.7). One that cannot be taken now leaves its timer
                // due for a later tick.
                if !self.offer_timer(&timer) {
                    break;
                }
                fired += 1;
                continue;
            }
            if let Some(command) = self.core.app.on_timer(&self.core.state, &timer) {
                let ctx = DecideCtx::new(
                    self.now,
                    self.cfg.partition,
                    self.assigned.next(),
                    &timer.key,
                    b"",
                    b"",
                );
                // Timer-synthesized commands bypass `Hooks::before_decide` (D45).
                let decided =
                    self.core
                        .app
                        .decide(&self.core.state, &command, &ctx, &mut self.facts);
                if decided.is_err() {
                    self.facts.clear();
                }
            }
            if !self.write_timer(&timer.key, timer.id) {
                break;
            }
            fired += 1;
        }
        self.core.timers.prepare_due(self.now);
        fired
    }

    /// Writes the record of a timer that fired, with what `self.facts`
    /// holds, and passes it on. Returns false when there is no room for it
    /// now: the timer stays due and is tried again, from the start, in the
    /// next batch.
    fn write_timer(&mut self, key: &[u8], id: u64) -> bool {
        // The key the record is written with, which the after-commit hook
        // and the subscribers are shown.
        let mut key = key;
        let lsn = match self.write_record(key, None, Some(id), b"", None) {
            Ok(lsn) => lsn,
            Err((Cause::TimerCount, _)) => {
                // `max_timers` is currently full: keep the timer due without
                // counting `timers_dropped`, back off until `timer_retry_ms` or
                // until `timers.len()` drops below the current floor, and let
                // later due timers proceed.
                let floor = self.core.timers.len();
                self.retry_timer_with_floor(id, Some(floor));
                return true;
            }
            Err((Cause::Record | Cause::Limit, _)) => {
                // What the timer led to can never be written, on this tick or
                // a later one: its record is longer than the log takes in one
                // append. The timer is recorded as fired with nothing else,
                // without its key only if that record can never be written
                // with it, and counted as dropped once that record is
                // written. If there is no room for it, the loop stops and the
                // timer is tried again, from the start, in the next batch.
                // One whose `apply` broke a limit is recorded so too, though
                // the state holds part of that record: with tables, the copy
                // of the state is taken at a position past the timer's record,
                // so it is not fired again; without them, the engine stops
                // once the timer's record is durable, and a restart finds it
                // fired (D610).
                self.facts.clear();
                let bare = match self.write_record(key, None, Some(id), b"", None) {
                    Err((Cause::Record, _)) => {
                        key = b"";
                        self.write_record(key, None, Some(id), b"", None)
                    }
                    written => written,
                };
                match bare {
                    Ok(lsn) => {
                        self.stats.timers_dropped += 1;
                        lsn
                    }
                    Err(_) => return false,
                }
            }
            // No room in this batch, and it leads the next, or no position
            // left for any record.
            Err((Cause::Room, _)) => return false,
        };
        if !self.timer_retries.is_empty() {
            self.timer_retries.remove(&id);
        }
        self.stats.timers_fired += 1;
        let position = Position {
            partition: self.cfg.partition,
            lsn,
        };
        self.publish(key, position);
        self.apply_subscription_ends(lsn);
        self.stage_observer_delta(lsn, key, None);
        self.keep_for_hooks(lsn, key);
        true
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
        self.last_lsn = Lsn::ZERO;
        self.last_items.clear();
        // Queue every waiting checked resume's unqueued `Subscribed` into its
        // held queue before taking and recounting the held queues below.
        for id in self.jobs.ids() {
            let at = self.point_of_job(id);
            if let Some(job) = self.jobs.get_mut(id)
                && let Some(asked) = job.check.take()
            {
                let (gate, token) = (job.gate, job.token.clone());
                self.push_held(
                    at,
                    gate,
                    Class::Request,
                    token,
                    Outcome::Subscribed { mark: *asked },
                );
            }
        }
        self.memo.clear();
        self.pending_checks.clear();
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
                                .is_some_and(|(token, g)| *token == h.token && *g <= gate) =>
                        {
                            continue;
                        }
                        // An application-requested end for a subscription whose
                        // `Subscribed` was itself turned into a refusal above:
                        // the subscription was never in place, so emit nothing.
                        Outcome::Ended { .. } if matches!(h.class, Class::EndNotice(sub_gate) if sub_gate > point) =>
                        {
                            continue;
                        }
                        // A notice stays a notice: its subscriber has no request
                        // waiting, and must not be sent an answer.
                        Outcome::Lagged { key, .. } | Outcome::Ended { key, .. } => {
                            Outcome::Ended {
                                key,
                                refusal: Box::new(stopped()),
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
                    Class::Notice | Class::EndNotice(_) => {}
                }
                match at {
                    Point::Settled => self.at_settled.push_back(h),
                    Point::Durable => self.at_durable.push_back(h),
                }
            }
        }
        let waited = std::mem::take(&mut self.at_wait_durable);
        self.wait_durable_len = 0;
        for queue in waited.into_values() {
            for mut h in queue {
                if h.gate > self.durable {
                    h.gate = Lsn::ZERO;
                    h.outcome = Outcome::Refused(stopped());
                }
                self.waiting += 1;
                self.wait_durable_len += 1;
                self.at_wait_durable.entry(h.gate).or_default().push_back(h);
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
                        refusal: Box::new(stopped()),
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
                    refusal: Box::new(stopped()),
                },
            );
        }
        self.starting.clear();
        self.sub_ends.clear();
        self.building.clear();
        self.building_promise = Promise::Durable;
        self.buf_trim.reset_batch();
        self.buf_trim.reset_window();
        self.flying.clear();
        self.change = None;
        self.gather.end();
        self.commits.clear();
        self.observer_building.clear();
        self.observer_pending.clear();
        self.observer_producer = None;
        // Every request set aside is refused, and the one whose run was cut
        // short by a panic; a timer's command is dropped. None of them was
        // decided, so the refusal reveals nothing.
        if let Some(t) = self.tables.as_deref_mut() {
            while let Some(job) = t.hints.pop_front() {
                t.spent.push_back(job);
            }
            let mut tokens = Vec::new();
            t.drain(|token| tokens.push(token));
            for token in tokens {
                self.stats.refused += 1;
                self.waiting += 1;
                self.ready.push_back(Held {
                    gate: Lsn::ZERO,
                    seq: 0,
                    class: Class::Request,
                    token,
                    outcome: Outcome::Refused(stopped()),
                });
            }
        }
        self.stopped = Some(refusal);
    }
}

// ---- an application with tables

/// Runs of one request that may miss before it is refused.
const RUNS_MAX: u8 = 8;

/// Requests set aside that run again in one turn, oldest first.
const RERUNS_A_TURN: usize = 64;

/// The most hints held to be installed at the next turn. One more is
/// handed back at once, uninstalled.
const HINTS_HELD: usize = 256;

const TABLES: &str = "the application has tables";
const IN_SLOT: &str = "a load the engine holds is in its slot";

/// Why a run was set aside.
enum Aside {
    /// It read data the engine's table does not hold.
    Missed,
    /// Its record, of these framed bytes, does not fit what is left of the
    /// batch being built.
    NoRoom(u32),
}

/// Commands of one timer dropped in a row after which health names it.
const STUCK: u32 = 100;

/// Timers tried again that the engine keeps track of before it forgets
/// those set again or cancelled since.
const RETRIES_MAX: usize = 4096;

/// What the engine waits for after a record's `apply` broke a limit: a copy
/// of the partition at the head of its log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    /// Outside the minute after an earlier breach: `apply` wrote into the
    /// table and the timers, so the engine is built again from the copy,
    /// its table cold, and the requests set aside are refused.
    Rebuild,
    /// Within it: `apply` wrote aside, and only `State` may hold anything
    /// of the record. It alone is taken from the copy.
    State,
}

/// A timer whose command was dropped or deferred: the timer generation it was
/// deferred at, when it is tried again, how many times in a row, and any live
/// timer-count floor below which it becomes eligible immediately.
#[derive(Clone, Copy)]
struct Retry {
    generation: u64,
    at: Timestamp,
    count: u32,
    count_floor: Option<usize>,
}

/// The refusal of a repeat of a command that broke a limit.
fn repeat_refusal(breach: Breach) -> Refusal {
    Refusal::new(
        RefusalCode::TooLarge,
        format!(
            "{}; the same command broke it within the last minute",
            breach.detail()
        ),
    )
}

/// Why a request is turned away.
#[derive(Clone, Copy)]
enum Why {
    /// A bound of the tables, by its name.
    Bound(&'static str),
    /// Its runs missed [`RUNS_MAX`] times.
    Runs,
    /// Its loads did not come within `load_wait_ms`.
    Wait,
}

/// What the engine keeps for an application with tables: its table, the
/// requests set aside for data the table does not hold, and their loads.
struct Tables<A: App, T> {
    table: Table,
    /// What the run under way missed.
    misses: RefCell<Misses>,
    /// The records the run's facts name for `apply`.
    named: RefCell<ReadSet>,
    park: Park<A, T>,
    /// The loads, each in its slot, or `None` while a loader has it.
    jobs: Vec<Option<LoadJob>>,
    free: Vec<u32>,
    /// Loads asked and not handed out yet, in the order asked.
    asked: VecDeque<u32>,
    /// Loads handed back, installed at the start of the next turn.
    back: VecDeque<u32>,
    /// Hints handed back, installed at the start of the next turn after
    /// the loads.
    hints: VecDeque<LoadJob>,
    /// Hints installed or let go of, for the driver to take back, so that
    /// the partition thread frees none.
    spent: VecDeque<LoadJob>,
    /// Requests that could not ask every load they need, with their turn,
    /// in the order they found the pool empty.
    starved: VecDeque<(u32, u32)>,
    /// The newest version given and not taken yet.
    newest: Option<Arc<dyn StateVersion>>,
    /// The version taken: R is its position.
    version: Option<Arc<dyn StateVersion>>,
    /// The version the last take let go of, for the driver to drop off the
    /// partition thread.
    retired: Option<Arc<dyn StateVersion>>,
    residency: Arc<Residency>,
    /// What `prefetch` names for a request being set aside.
    hinted: ReadSet,
    /// Timers whose commands are set aside, with their stamps: a timer is
    /// not fired again while its stamp is the one set aside.
    parked_timers: HashMap<u64, u64>,
    /// The token of the request set aside whose run is under way, so that a
    /// panic in it leaves its answer to the stop.
    running: Option<T>,
    /// `load_wait_ms`, in nanoseconds.
    load_wait: u64,
    /// Writes made since the hand last made room.
    last_writes: usize,
    /// Loads read below R and asked again.
    dropped: u64,
    /// Where a record's writes wait inside the minute after a breach.
    overlay: Overlay,
    /// Where its timers wait meanwhile.
    held_timers: Vec<TimerOp>,
    /// The partition's memory of breaches: kept across a rebuild, and
    /// handed from one engine to the next by a member.
    breaches: Box<Breaches>,
    /// Set from a breach until the state is taken again.
    wait: Option<Wait>,
}

impl<A: App, T> Tables<A, T> {
    fn new(
        specs: &[TableSpec],
        cfg: &EngineConfig,
        applied: Lsn,
        shared_residency: Option<Arc<Residency>>,
    ) -> Tables<A, T> {
        let mut table = Table::new(
            specs,
            Sizes {
                bytes: cfg.state_table_bytes,
                pin_bytes: cfg.pin_bytes,
                range_slots: cfg.range_slots,
            },
        );
        // The engine is built at the head: nothing is written above it.
        table.advance(applied);
        let residency = match shared_residency {
            Some(residency) => {
                residency.clear();
                residency
            }
            None => Arc::new(Residency::new(
                specs.iter().map(|s| s.id).collect(),
                2 * table.slots(),
            )),
        };
        table.tag(Arc::clone(&residency));
        let loads = cfg.loads_max.clamp(1, (NONE - 1) as usize) as u32;
        let parked = cfg.parked_commands_max.max(1);
        Tables {
            table,
            misses: RefCell::new(Misses::new()),
            named: RefCell::new(reserved(limits::RECORD_NAMED)),
            park: Park::new(
                cfg.parked_commands_max,
                cfg.parked_per_tenant,
                cfg.parked_commands_bytes,
            ),
            jobs: (0..loads).map(|slot| Some(LoadJob::new(slot))).collect(),
            free: (0..loads).rev().collect(),
            asked: VecDeque::with_capacity(loads as usize),
            back: VecDeque::with_capacity(loads as usize),
            hints: VecDeque::with_capacity(HINTS_HELD),
            spent: VecDeque::with_capacity(HINTS_HELD),
            starved: VecDeque::with_capacity(parked),
            newest: None,
            version: None,
            retired: None,
            residency,
            hinted: reserved(MISSES_MAX),
            parked_timers: HashMap::with_capacity(parked),
            running: None,
            load_wait: u64::from(cfg.load_wait_ms) * 1_000_000,
            last_writes: 0,
            dropped: 0,
            overlay: Overlay::new(),
            held_timers: Vec::with_capacity(limits::RECORD_NAMED),
            breaches: Box::new(Breaches::new()),
            wait: None,
        }
    }

    /// The reader for one run, its recorder of misses cleared.
    fn reads(&self) -> Reads<'_> {
        self.misses.borrow_mut().clear();
        Reads {
            table: &self.table,
            misses: &self.misses,
            named: &self.named,
        }
    }

    fn is_idle(&self) -> bool {
        !self.park.has_ready()
            && self.asked.is_empty()
            && self.back.is_empty()
            && self.hints.is_empty()
            && self.newest.is_none()
    }

    /// Whether the timer's command is set aside with the stamp the timer
    /// holds now.
    fn parks_timer(&self, id: u64, stamps: &Stamps) -> bool {
        stamps
            .get(id)
            .is_some_and(|stamp| self.parked_timers.get(&id) == Some(&stamp))
    }

    /// Takes the newest version given, if it is not older than R: R moves
    /// up to it.
    fn take_version(&mut self) -> bool {
        let Some(version) = self.newest.take() else {
            return false;
        };
        // What is let go of waits for the driver; one it has not taken yet
        // is dropped here.
        if version.position() >= self.table.r() {
            self.table.advance(version.position());
            self.retired = self.version.replace(version);
        } else {
            self.retired = Some(version);
        }
        true
    }

    /// Installs a load that came back, by the rule of the table, and holds
    /// it for its request until the request runs.
    fn install_back(&mut self, slot: u32) {
        let Tables {
            table,
            park,
            jobs,
            free,
            asked,
            dropped,
            ..
        } = self;
        let job = jobs[slot as usize].as_mut().expect(IN_SLOT);
        let at = job.owner;
        if !park.is_waiting(at, job.turn) || job.failed || !job.ran {
            // Nothing waits for it, or the store failed it. A failed load is
            // not asked again: its request is refused once `load_wait_ms`
            // has passed.
            free.push(slot);
            return;
        }
        if !install_job(table, job) {
            // Read from a version below R: asked again.
            *dropped += 1;
            asked.push_back(slot);
            return;
        }
        job.evicted = table.evicted;
        let bytes = job.held();
        let s = park.slot_mut(at);
        job.next = s.held;
        s.held = slot;
        s.out -= 1;
        let ready = s.out == 0 && !s.starved;
        park.charge(at, bytes);
        if ready {
            park.ready(at);
        }
    }

    /// Wakes the requests that found the pool of loads empty, in order, as
    /// loads come free and once their other loads are in.
    fn wake_starved(&mut self) {
        while !self.free.is_empty()
            && let Some(&(at, turn)) = self.starved.front()
        {
            if !self.park.is_waiting(at, turn) || !self.park.slot(at).starved {
                self.starved.pop_front();
                continue;
            }
            if self.park.slot(at).out > 0 {
                break;
            }
            self.starved.pop_front();
            self.park.slot_mut(at).starved = false;
            self.park.ready(at);
        }
    }

    /// Reads what the run missed from the version's tables in memory, and
    /// installs it. Returns whether the table now knows every miss, so the
    /// run can go again at once. Never reads the disk.
    fn read_directly(&mut self) -> bool {
        let Some(version) = self.version.as_deref() else {
            return false;
        };
        let misses = self.misses.get_mut();
        let ranges = misses.set.ranges().next().is_some();
        let x = version.position();
        let mut all = true;
        for (id, key) in misses.set.keys() {
            if self.table.knows(id, key) {
                continue;
            }
            if let Ok(value) = version.get_in_memory(id, key) {
                self.table.install(id, key, value, x);
            }
            all &= self.table.knows(id, key);
        }
        all && !ranges
    }

    /// Asks the loads for what the run of the request at `at` missed, then
    /// for what was hinted while loads are free. Returns how many it asked.
    fn ask(&mut self, at: u32, now: Timestamp) -> u64 {
        let turn = self.park.waiting(at, now);
        let Tables {
            table,
            misses,
            park,
            jobs,
            free,
            asked,
            starved,
            hinted,
            ..
        } = self;
        let misses = misses.get_mut();
        let mut n: u16 = 0;
        let mut short = false;
        for (id, key) in misses.set.keys() {
            if table.knows(id, key) {
                continue;
            }
            if !ask_one(jobs, free, asked, at, turn, |job| job.ask_key(id, key)) {
                short = true;
                break;
            }
            n += 1;
        }
        if !short {
            for ((id, range), &limit) in misses.set.ranges().zip(&misses.limits) {
                if !ask_one(jobs, free, asked, at, turn, |job| {
                    job.ask_range(id, range, limit);
                }) {
                    short = true;
                    break;
                }
                n += 1;
            }
        }
        if !short {
            // What the application named ahead, while loads are free: a hint
            // never makes a request wait for one.
            let keys = hinted.keys().take(MISSES_MAX);
            for (id, key) in keys {
                if table.knows(id, key) {
                    continue;
                }
                if !ask_one(jobs, free, asked, at, turn, |job| job.ask_key(id, key)) {
                    break;
                }
                n += 1;
            }
            for (id, range) in hinted.ranges().take(MISSES_MAX) {
                if !table.ordered(id) {
                    continue;
                }
                if !ask_one(jobs, free, asked, at, turn, |job| {
                    job.ask_range(id, range, limits::RANGE_RECORDS);
                }) {
                    break;
                }
                n += 1;
            }
        }
        hinted.clear();
        let s = park.slot_mut(at);
        s.out = n;
        s.starved = short;
        if short {
            starved.push_back((at, turn));
        } else if n == 0 {
            park.ready(at);
        }
        u64::from(n)
    }

    /// Installs again what the request at `at` holds, before it runs again:
    /// what the hand evicted since comes back without a load. A load is
    /// installed again only if the hand has evicted something since it was
    /// last installed, so one installed before R moved is not asked again
    /// for that alone. Returns false when some of it was evicted, was read
    /// below R and is asked again; the request waits for it.
    fn reinstall(&mut self, at: u32, now: Timestamp) -> bool {
        let Tables {
            table,
            park,
            jobs,
            asked,
            dropped,
            ..
        } = self;
        let mut j = park.slot(at).held;
        let (mut kept, mut again, mut n, mut bytes) = (NONE, NONE, 0u16, 0usize);
        while j != NONE {
            let job = jobs[j as usize].as_mut().expect(IN_SLOT);
            let next = job.next;
            let known = job.evicted == table.evicted
                || (job.shape == Shape::Key && table.knows(job.table, job.key()));
            if known || install_job(table, job) {
                job.evicted = table.evicted;
                job.next = kept;
                kept = j;
            } else {
                job.next = again;
                again = j;
                n += 1;
                bytes += job.held();
            }
            j = next;
        }
        park.slot_mut(at).held = kept;
        if again == NONE {
            return true;
        }
        *dropped += u64::from(n);
        park.release(at, bytes);
        let turn = park.waiting(at, now);
        while again != NONE {
            let job = jobs[again as usize].as_mut().expect(IN_SLOT);
            let next = std::mem::replace(&mut job.next, NONE);
            job.turn = turn;
            asked.push_back(again);
            again = next;
        }
        park.slot_mut(at).out = n;
        false
    }

    /// Puts back the request of the slot at `at` after a run that did not
    /// end it.
    fn put_back(&mut self, at: u32, request: Request<A, T>) {
        if let Request::Timer { id, stamp, .. } = &request {
            self.parked_timers.insert(*id, *stamp);
        }
        self.park.slot_mut(at).request = Some(request);
    }

    /// Frees the loads the request at `at` holds.
    fn release_jobs(&mut self, at: u32) {
        let s = self.park.slot_mut(at);
        let mut j = std::mem::replace(&mut s.held, NONE);
        s.out = 0;
        s.starved = false;
        while j != NONE {
            let job = self.jobs[j as usize].as_mut().expect(IN_SLOT);
            let next = std::mem::replace(&mut job.next, NONE);
            self.free.push(j);
            j = next;
        }
    }

    /// Takes every request set aside and the one whose run was under way,
    /// giving each token to `each`, and frees every load the engine holds. A
    /// load a loader has comes back to the pool when it is handed back.
    fn drain(&mut self, mut each: impl FnMut(T)) {
        self.park.drain(|request| {
            if let Some(token) = request.into_token() {
                each(token);
            }
        });
        if let Some(token) = self.running.take() {
            each(token);
        }
        self.free.clear();
        for (slot, job) in self.jobs.iter_mut().enumerate() {
            if let Some(job) = job {
                job.next = NONE;
                self.free.push(slot as u32);
            }
        }
        self.asked.clear();
        self.back.clear();
        self.starved.clear();
        self.parked_timers.clear();
        self.hinted.clear();
    }
}

/// Takes a free load for the request at `at` in its turn `turn`, and asks
/// it with `ask`. Returns false when the pool is empty.
fn ask_one(
    jobs: &mut [Option<LoadJob>],
    free: &mut Vec<u32>,
    asked: &mut VecDeque<u32>,
    at: u32,
    turn: u32,
    ask: impl FnOnce(&mut LoadJob),
) -> bool {
    let Some(slot) = free.pop() else {
        return false;
    };
    let job = jobs[slot as usize].as_mut().expect(IN_SLOT);
    ask(job);
    job.owner = at;
    job.turn = turn;
    job.next = NONE;
    asked.push_back(slot);
    true
}

/// Installs what a load read, by the rule of the table. Returns false when
/// it was read below R.
fn install_job(table: &mut Table, job: &LoadJob) -> bool {
    match job.shape {
        Shape::Key => {
            let (key, value) = job.key_result();
            table.install(job.table, key, value, job.x)
        }
        Shape::Range { .. } => {
            let (low, records, high) = job.range_result();
            table.install_range(job.table, low, records, high, job.x)
        }
    }
}

impl<A: App, T: Clone + Eq + Hash, H: Hooks<A>> Engine<A, T, H> {
    // ---- the driver's side of the tables: not stable

    /// Gives the engine a version of the partition's tables its standby
    /// published, taken at the start of the next turn: R moves up to its
    /// position. Returns the version given before that was not taken yet,
    /// if any, for the driver to drop off the partition thread. For an
    /// application with no tables it does nothing.
    #[doc(hidden)]
    pub fn take_version(
        &mut self,
        version: Arc<dyn StateVersion>,
    ) -> Option<Arc<dyn StateVersion>> {
        let t = self.tables.as_deref_mut()?;
        t.newest.replace(version)
    }

    /// The version a turn let go of when it took a newer one, for the
    /// driver to drop off the partition thread. The engine keeps one: one
    /// not taken by the next take is dropped there.
    #[doc(hidden)]
    pub fn retired(&mut self) -> Option<Arc<dyn StateVersion>> {
        self.tables.as_deref_mut()?.retired.take()
    }

    /// Takes every table version still held by this stopped engine so the
    /// driver can drop them off the partition thread.
    pub(crate) fn take_versions(&mut self, out: &mut Vec<Arc<dyn StateVersion>>) {
        let Some(t) = self.tables.as_deref_mut() else {
            return;
        };
        out.extend(t.retired.take());
        out.extend(t.newest.take());
        out.extend(t.version.take());
    }

    /// Empties the engine's table, if everything in it is in the version it
    /// holds and nothing waits on it: R at the last position given out,
    /// nothing set aside, no breach being dealt with. Every key then misses
    /// again. A stopped engine keeps its table. The simulator makes misses
    /// so; nothing else needs it.
    #[doc(hidden)]
    pub fn forget(&mut self) -> bool {
        let assigned = self.assigned;
        if self.stopped.is_some() {
            return false;
        }
        let Some(t) = self.tables.as_deref_mut() else {
            return false;
        };
        if t.table.r() != assigned || t.wait.is_some() || !t.park.is_empty() {
            return false;
        }
        t.table.clear(assigned);
        t.last_writes = 0;
        true
    }

    /// The record under `key` as the engine's table holds it: `None` if the
    /// table does not know it, `Some(None)` if it knows it absent. For the
    /// simulator's oracle, at a quiet moment.
    #[doc(hidden)]
    pub fn table_get(&self, table: TableId, key: &[u8]) -> Option<Option<&[u8]>> {
        match self.tables.as_ref()?.table.get(table, key) {
            Look::Known(value) => Some(value),
            Look::Unknown => None,
        }
    }

    /// The counter under `key` as the engine's table holds it, its lanes
    /// written into `lanes`: `None` if the table does not know it whole,
    /// `Some(present)` otherwise.
    #[doc(hidden)]
    pub fn table_count(&self, table: TableId, key: &[u8], lanes: &mut [i128]) -> Option<bool> {
        match self.tables.as_ref()?.table.count(table, key, lanes) {
            Look::Known(present) => Some(present),
            Look::Unknown => None,
        }
    }

    /// Every `(TableId, key)` currently known whole in the engine's table,
    /// for the simulator's oracle.
    #[doc(hidden)]
    pub fn table_keys(&self) -> Vec<(TableId, Vec<u8>)> {
        match self.tables.as_ref() {
            Some(t) => t.table.resident_keys(),
            None => Vec::new(),
        }
    }

    /// The next load to run, if any. The driver runs it against the newest
    /// version it holds ([`LoadJob::run`]), off the partition thread, and
    /// hands it back with [`Engine::loaded`].
    #[doc(hidden)]
    pub fn next_load(&mut self) -> Option<LoadJob> {
        let t = self.tables.as_deref_mut()?;
        while let Some(slot) = t.asked.pop_front() {
            let job = t.jobs[slot as usize].as_ref().expect(IN_SLOT);
            if t.park.is_waiting(job.owner, job.turn) {
                return t.jobs[slot as usize].take();
            }
            // Its request left, or asked again.
            t.free.push(slot);
        }
        None
    }

    /// Hands back a load from [`Engine::next_load`], run or failed. What it
    /// read is installed at the start of the next turn.
    #[doc(hidden)]
    pub fn loaded(&mut self, job: LoadJob) {
        let stopped = self.stopped.is_some();
        let Some(t) = self.tables.as_deref_mut() else {
            return;
        };
        if job.slot == HINT {
            if stopped || t.hints.len() >= HINTS_HELD {
                t.spent.push_back(job);
            } else {
                t.hints.push_back(job);
            }
            return;
        }
        let slot = job.slot;
        assert!(
            t.jobs[slot as usize].is_none(),
            "a load was handed back that the engine holds"
        );
        t.jobs[slot as usize] = Some(job);
        if stopped {
            t.free.push(slot);
        } else {
            t.back.push_back(slot);
        }
    }

    /// A hint the engine is done with, installed or not, for the driver to
    /// ask again ([`LoadJob::rehint`]) or drop off the partition thread.
    #[doc(hidden)]
    pub fn spent(&mut self) -> Option<LoadJob> {
        self.tables.as_deref_mut()?.spent.pop_front()
    }

    /// The newest version of the tables the engine holds or was given: at
    /// start, the version at the head it was built with. For the driver to
    /// seed what its loaders read from.
    #[doc(hidden)]
    pub fn tables_version(&self) -> Option<Arc<dyn StateVersion>> {
        let t = self.tables.as_deref()?;
        t.newest.clone().or_else(|| t.version.clone())
    }

    /// The tags that tell which keys the engine's table holds, for the edge
    /// to send hints ahead of a command.
    #[doc(hidden)]
    pub fn residency(&self) -> Option<Arc<Residency>> {
        self.tables.as_ref().map(|t| Arc::clone(&t.residency))
    }

    /// The position a copy of the partition's state is wanted at, after a
    /// record's `apply` broke a limit: the head of the log, once the batch
    /// sealed without that record is durable. The driver then hands the
    /// engine a copy of its standby at that position with
    /// [`Engine::rebuild`]. Until it does, the engine decides nothing, and
    /// refuses what it is offered as overloaded (DX28219, DX28255).
    #[doc(hidden)]
    pub fn wants_state(&self) -> Option<Lsn> {
        (self.waits_state()
            && self.stopped.is_none()
            && self.flying.is_empty()
            && self.building.is_empty()
            && self.change.is_none()
            && self.durable == self.assigned)
            .then_some(self.assigned)
    }

    /// Takes the state again from `core`, a copy of the partition's standby
    /// at [`Engine::wants_state`]. After a breach outside the minute that
    /// follows an earlier one, the engine is built again from it, as a new
    /// primary's is, its table cold. Within that minute only `State` is
    /// taken from it: the table, the timers and the requests set aside are
    /// the engine's own, which the record never reached.
    ///
    /// Fails, changing nothing, when no copy is wanted or `core` is not at
    /// that position.
    #[doc(hidden)]
    pub fn rebuild(&mut self, core: Core<A>) -> Result<(), EngineError> {
        self.check();
        let Some(head) = self.wants_state() else {
            return Err(EngineError::Snapshot(
                "the engine is not waiting for a copy of its state".into(),
            ));
        };
        if core.partition() != self.cfg.partition || core.applied != head {
            return Err(EngineError::Snapshot(format!(
                "a copy of partition {} at {} is wanted, and the copy is of partition {} at {}",
                self.cfg.partition,
                head,
                core.partition(),
                core.applied
            )));
        }
        if core.is_poisoned() {
            return Err(EngineError::Poisoned);
        }
        let wait = self.tables.as_deref().and_then(|t| t.wait);
        match wait {
            Some(Wait::State) => self.core.take_state(core),
            _ => {
                self.refuse_parked();
                let mut core = core;
                core.set_idem_legacy_max_records(self.cfg.effective_idem_legacy_max_records());
                let version = core.take_tables();
                // The copy holds the same entries of the system at the same
                // position; what is watched, and not yet taken, stays.
                core.watched = self.core.watched.take();
                self.core = core;
                let t = self.tables.as_deref_mut().expect(TABLES);
                t.table.clear(head);
                if version.is_some() {
                    t.newest = version;
                }
                t.overlay.clear();
                t.held_timers.clear();
                // The copy's timers hold generations of their own.
                self.timer_retries.clear();
                t.last_writes = 0;
            }
        }
        self.last_lsn = Lsn::ZERO;
        self.last_items.clear();
        self.tables.as_deref_mut().expect(TABLES).wait = None;
        Ok(())
    }

    /// The breaches that opened the minute in which `apply` writes aside,
    /// or held it open, by tenant: the first 64 tenants by name, the others
    /// together under `(others)` (DX28281).
    #[doc(hidden)]
    pub fn window_breaches(&self) -> Vec<(Vec<u8>, u64)> {
        self.tables
            .as_ref()
            .map_or_else(Vec::new, |t| t.breaches.by_tenant())
    }

    /// The timers whose commands were dropped 100 times or more in a row,
    /// by id (DX28227).
    #[doc(hidden)]
    pub fn stuck_timers(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self
            .timer_retries
            .iter()
            .filter(|(id, r)| {
                r.count >= STUCK && self.core.timers.generation(**id) == Some(r.generation)
            })
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Takes the partition's memory of breaches, for the engine that comes
    /// next on this replica.
    pub(crate) fn take_breaches(&mut self) -> Option<Box<Breaches>> {
        let t = self.tables.as_deref_mut()?;
        Some(std::mem::replace(
            &mut t.breaches,
            Box::new(Breaches::new()),
        ))
    }

    /// Gives the engine the partition's memory of breaches, from the engine
    /// before it.
    pub(crate) fn give_breaches(&mut self, breaches: Box<Breaches>) {
        if let Some(t) = self.tables.as_deref_mut() {
            t.breaches = breaches;
        }
    }

    /// Whether the engine waits for a copy of its state after a breach.
    fn waits_state(&self) -> bool {
        self.tables.as_ref().is_some_and(|t| t.wait.is_some())
    }

    /// Refuses the requests set aside, as overloaded, when the engine is to
    /// be built again: none was decided, so each may be sent again.
    fn refuse_parked(&mut self) -> bool {
        let Some(t) = self.tables.as_deref_mut() else {
            return false;
        };
        if t.wait != Some(Wait::Rebuild) || t.park.is_empty() {
            return false;
        }
        let mut tokens = Vec::new();
        t.drain(|token| tokens.push(token));
        let refusal = self.rebuilding();
        for token in tokens {
            self.stats.refused += 1;
            self.waiting += 1;
            self.ready.push_back(Held {
                gate: Lsn::ZERO,
                seq: 0,
                class: Class::Request,
                token,
                outcome: Outcome::Refused(refusal.clone()),
            });
        }
        true
    }

    // ---- inside

    /// Whether timer `id` is currently waiting out a retry back-off with the
    /// generation it still holds, and (for count-limit deferrals) live timer
    /// count has not dropped below `count_floor`.
    fn timer_retrying(&self, id: u64) -> bool {
        let cur_len = self.core.timers.len();
        self.timer_retries.get(&id).is_some_and(|r| {
            r.at > self.now
                && self.core.timers.generation(id) == Some(r.generation)
                && r.count_floor.is_none_or(|floor| cur_len >= floor)
        })
    }

    /// When the earliest timer not set aside is due, or is tried again.
    fn next_due(&self) -> Option<Timestamp> {
        let stamps = &self.core.stamps;
        let has_parked = self
            .tables
            .as_ref()
            .is_some_and(|t| !t.parked_timers.is_empty());
        if !has_parked && self.timer_retries.is_empty() {
            return self.core.timers.next_due();
        }
        let parks = |id: u64| {
            self.tables
                .as_ref()
                .is_some_and(|t| t.parks_timer(id, stamps))
        };
        let due = self
            .core
            .timers
            .in_order()
            .find(|x| !parks(x.id) && !self.timer_retrying(x.id))
            .map(|x| x.due);
        let cur_len = self.core.timers.len();
        let again = self
            .timer_retries
            .iter()
            .filter(|(id, r)| {
                self.core.timers.generation(**id) == Some(r.generation)
                    && r.count_floor.is_none_or(|floor| cur_len >= floor)
            })
            .filter(|(id, _)| !parks(**id))
            .map(|(_, r)| r.at)
            .min();
        due.into_iter().chain(again).min()
    }

    /// The earliest timer that is due, not set aside and not waiting to be
    /// tried again.
    fn due_timer(&self) -> Option<&Timer> {
        let stamps = &self.core.stamps;
        let has_parked = self
            .tables
            .as_ref()
            .is_some_and(|t| !t.parked_timers.is_empty());
        if !has_parked && self.timer_retries.is_empty() {
            return self.core.timers.peek_due(self.now);
        }
        self.core
            .timers
            .in_order()
            .take_while(|x| x.due <= self.now)
            .find(|x| {
                !self
                    .tables
                    .as_ref()
                    .is_some_and(|t| t.parks_timer(x.id, stamps))
                    && !self.timer_retrying(x.id)
            })
    }

    /// Defers a due timer's execution until `now + timer_retry_ms` (or earlier
    /// once `timers.len() < floor` when `count_floor` is `Some(floor)`),
    /// counting consecutive retries on the same timer generation.
    fn retry_timer_with_floor(&mut self, id: u64, count_floor: Option<usize>) {
        let Some(generation) = self.core.timers.generation(id) else {
            return;
        };
        let now = self.now;
        if self.timer_retries.len() >= RETRIES_MAX {
            let timers = &self.core.timers;
            self.timer_retries
                .retain(|id, r| timers.generation(*id) == Some(r.generation));
        }
        let r = self.timer_retries.entry(id).or_insert(Retry {
            generation,
            at: now,
            count: 0,
            count_floor,
        });
        if r.generation != generation {
            *r = Retry {
                generation,
                at: now,
                count: 0,
                count_floor,
            };
        }
        r.count += 1;
        r.at = Timestamp(now.0.saturating_add(self.timer_retry_ns));
        r.count_floor = count_floor;
        self.stats.timer_retries += 1;
        if r.count == STUCK {
            self.stats.timers_stuck += 1;
        }
    }

    /// Drops a timer's command: the timer is tried again after
    /// `timer_retry_ms`, and the drops in a row are counted.
    fn retry_timer(&mut self, id: u64, stamp: u64) {
        if self.core.stamps.get(id) == Some(stamp) {
            self.retry_timer_with_floor(id, None);
        }
    }

    /// When the oldest request waiting for loads has waited `load_wait_ms`.
    fn load_deadline(&self) -> Option<Timestamp> {
        let t = self.tables.as_ref()?;
        t.park
            .oldest_wait()
            .map(|since| Timestamp(since.0.saturating_add(t.load_wait)))
    }

    /// Makes room before a run: the hand works for the writes made since it
    /// last did. Names the bound short of one record's room, for a request
    /// that writes.
    fn room_for(&mut self, writes: bool) -> Option<&'static str> {
        let t = self.tables.as_deref_mut()?;
        let entries = std::mem::take(&mut t.last_writes);
        if t.table.make_room(entries) || !writes {
            None
        } else {
            t.table.short()
        }
    }

    /// Takes a request of an application with tables: behind the requests
    /// set aside for its key, in order with them, or run now.
    fn offer(&mut self, caller: &Caller<'_>, request: Request<A, T>) {
        let t = self.tables.as_deref_mut().expect(TABLES);
        if t.park.chain(caller.key).is_none() {
            self.run_fresh(caller, request);
            return;
        }
        // A repeat of a command already decided gets its stored reply, and
        // never waits behind the chain (4.2 step 1, DX28221).
        let request = match request {
            Request::Command {
                token,
                idem: Some(idem),
                command,
                meta,
                promise,
            } => {
                let scope = (!self.scope.is_empty()).then_some(&self.scope[..]);
                let place = self.core.idem.place(idem, caller.key, scope);
                match self.repeat(token, caller.key, place, Point::of(promise)) {
                    Some(token) => Request::Command {
                        token,
                        idem: Some(idem),
                        command,
                        meta,
                        promise,
                    },
                    None => return,
                }
            }
            request => request,
        };
        let t = self.tables.as_deref_mut().expect(TABLES);
        if let Some(full) = t.park.full(caller) {
            self.turn_away(request, Why::Bound(full.name()));
            return;
        }
        t.park.park(caller, request);
        // Its answer is the engine's to give from here on.
        self.taken += 1;
    }

    /// Runs a request no chain holds back: again at once while the direct
    /// read finds what it missed, set aside otherwise. Returns false only
    /// for a timer's command that cannot be taken now: its timer stays due.
    fn run_fresh(&mut self, caller: &Caller<'_>, mut request: Request<A, T>) -> bool {
        let mut runs = 0;
        loop {
            if let Some(bound) = self.room_for(request.writes()) {
                return self.turn_away(request, Why::Bound(bound));
            }
            let Some((aside, back)) = self.run(caller, request) else {
                return true;
            };
            if let Aside::NoRoom(needed) = aside {
                // The run is lost to the batch, and not counted.
                return self.set_aside(caller, back, runs, needed);
            }
            runs += 1;
            self.stats.misses += 1;
            if runs >= RUNS_MAX {
                return self.turn_away(back, Why::Runs);
            }
            if self.tables.as_deref_mut().expect(TABLES).read_directly() {
                self.stats.direct_reads += 1;
                request = back;
                continue;
            }
            return self.set_aside(caller, back, runs, 0);
        }
    }

    /// Sets a request aside as the first of a new chain for its key: asking
    /// the loads its run missed, or, when its record of `needed` framed
    /// bytes did not fit what was left of the batch (`needed` > 0), ready
    /// to run once it fits. Returns false only for a timer's command that
    /// cannot be set aside: its timer stays due.
    fn set_aside(
        &mut self,
        caller: &Caller<'_>,
        request: Request<A, T>,
        runs: u8,
        needed: u32,
    ) -> bool {
        let ask = needed == 0;
        let t = self.tables.as_deref_mut().expect(TABLES);
        if let Some(full) = t.park.full(caller) {
            return self.turn_away(request, Why::Bound(full.name()));
        }
        if ask && t.misses.get_mut().set.len() > t.free.len() {
            return self.turn_away(request, Why::Bound("loads_max"));
        }
        if request.token().is_some() {
            // Its answer is the engine's to give from here on.
            self.taken += 1;
        }
        if let Request::Timer { id, stamp, .. } = &request {
            t.parked_timers.insert(*id, *stamp);
        }
        let (at, _) = t.park.park(caller, request);
        let s = t.park.slot_mut(at);
        s.runs = runs;
        s.needed = needed;
        if !ask {
            t.park.ready(at);
            return true;
        }
        // What the application names ahead is asked with what the run
        // missed, once. A hint costs time, never correctness: one that
        // panics names nothing.
        t.hinted.clear();
        let app = &self.core.app;
        let named = catch_unwind(AssertUnwindSafe(|| match &t.park.slot(at).request {
            Some(Request::Command { command, .. } | Request::Timer { command, .. }) => {
                app.prefetch(command, caller.key, &mut t.hinted);
            }
            Some(Request::Query { query, .. }) => {
                app.prefetch_query(query, caller.key, &mut t.hinted);
            }
            Some(Request::Subscribe { .. }) => {
                app.prefetch_admit(caller.key, caller.principal, &mut t.hinted);
            }
            _ => {}
        }));
        if named.is_err() {
            t.hinted.clear();
        }
        self.stats.loads += t.ask(at, self.now);
        true
    }

    /// Refuses a request at a bound of the tables, saying which. A timer's
    /// command is dropped instead, and false returned: its timer stays due.
    fn turn_away(&mut self, request: Request<A, T>, why: Why) -> bool {
        if let Request::Timer { id, stamp, .. } = request {
            // There is nobody to tell: the command is dropped, and the timer
            // is tried again after `timer_retry_ms` (DX28227).
            self.retry_timer(id, stamp);
            return true;
        }
        let Some(token) = request.into_token() else {
            return false;
        };
        self.stats.table_refusals += 1;
        let mut refusal = Refusal::overloaded(self.cfg.retry_after_ms);
        refusal.detail = match why {
            Why::Bound(name) => format!("the partition is at its bound {name}"),
            Why::Runs => format!("the request missed data in {RUNS_MAX} runs"),
            Why::Wait => "the data the request needs did not load within load_wait_ms".into(),
        };
        self.refuse(token, refusal);
        true
    }

    /// One run of a request whose turn it is. Hands the request back when
    /// it is to be set aside.
    fn run(
        &mut self,
        caller: &Caller<'_>,
        request: Request<A, T>,
    ) -> Option<(Aside, Request<A, T>)> {
        match request {
            Request::Command {
                token,
                idem,
                command,
                meta,
                promise,
            } => {
                self.take_scope(caller, idem.is_some());
                self.decide(token, caller, idem, command, meta, promise)
            }
            Request::Query {
                token,
                after,
                query,
                promise,
            } => self
                .answer(token, caller, after, query, promise)
                .map(|query| (Aside::Missed, query)),
            Request::Signal { token, payload } => {
                self.pass_on(token, caller.key, payload);
                None
            }
            Request::Subscribe {
                token,
                after,
                promise,
                override_judgement,
            } => self
                .run_admit(token, caller, after, promise, override_judgement)
                .map(|sub| (Aside::Missed, sub)),
            Request::Timer { id, stamp, command } => self.run_timer(caller.key, id, stamp, command),
        }
    }

    /// Runs the command of a timer and writes its record. A timer cancelled
    /// or set again since its command was set aside has another stamp, and
    /// the command is dropped.
    fn run_timer(
        &mut self,
        key: &[u8],
        id: u64,
        stamp: u64,
        command: A::Command,
    ) -> Option<(Aside, Request<A, T>)> {
        if self.core.stamps.get(id) != Some(stamp) {
            return None;
        }
        if self.core.read_only_fence.check_timer_commit().is_err() {
            self.retry_timer(id, stamp);
            return None;
        }
        let reads = self.tables.as_deref().map(Tables::reads);
        let mut ctx = DecideCtx::new(
            self.now,
            self.cfg.partition,
            self.assigned.next(),
            key,
            b"",
            b"",
        );
        if let Some(reads) = &reads {
            ctx = ctx.with_store(reads);
        }
        self.facts.clear();
        self.reply.clear();
        // Timer-synthesized commands bypass `Hooks::before_decide` (D45).
        let decided = self
            .core
            .app
            .decide(&self.core.state, &command, &ctx, &mut self.facts);
        let mut named = None;
        if let Some(reads) = &reads
            && (reads.missed()
                || (decided.is_ok()
                    && reads
                        .named_missing(self.core.app.as_ref(), &self.facts)
                        .unwrap_or_else(|breach| {
                            named = Some(breach);
                            false
                        })))
        {
            self.facts.clear();
            return Some((Aside::Missed, Request::Timer { id, stamp, command }));
        }
        if decided.is_err() {
            self.facts.clear();
        }
        if named.is_some() {
            // Its facts name more records for `apply` than one record may:
            // the timer is recorded as fired with nothing else.
            self.facts.clear();
            self.stats.limit_breaches += 1;
            self.stats.timers_dropped += 1;
        }
        if !self.write_timer(key, id) {
            // No room in this batch: the run is lost, and it waits for the
            // next.
            return Some((
                Aside::NoRoom(self.wanted),
                Request::Timer { id, stamp, command },
            ));
        }
        None
    }

    /// Whether the batch being built has room for one more record of
    /// `needed` framed bytes, or of any size when `needed` is zero.
    fn batch_fits(&self, needed: u32) -> bool {
        self.batch_has_room()
            && (needed == 0 || self.building.framed_len() + needed as usize <= self.hard)
    }

    /// Takes the command of a timer that is due. Returns false when it
    /// cannot be taken now: the timer stays due.
    fn offer_timer(&mut self, timer: &Timer) -> bool {
        let Some(command) = self.core.app.on_timer(&self.core.state, timer) else {
            // Its record says only that it fired, and changes no table.
            return self.write_timer(&timer.key, timer.id);
        };
        let stamp = self.core.stamps.get(timer.id).unwrap_or(0);
        let caller = Caller::key(&timer.key);
        let request = Request::Timer {
            id: timer.id,
            stamp,
            command,
        };
        let t = self.tables.as_deref_mut().expect(TABLES);
        if t.park.chain(&timer.key).is_none() {
            return self.run_fresh(&caller, request);
        }
        if t.park.full(&caller).is_some() {
            self.retry_timer(timer.id, stamp);
            return true;
        }
        t.parked_timers.insert(timer.id, stamp);
        t.park.park(&caller, request);
        true
    }

    /// The start of a turn: the loads that came back, the newest version,
    /// the requests whose loads are late, then the requests set aside that
    /// can run again, oldest first.
    fn tables_turn(&mut self) -> bool {
        let now = self.now;
        let Some(t) = self.tables.as_deref_mut() else {
            return false;
        };
        // The loads that came in are installed before a newer version is
        // taken, so that they are not dropped for falling below R.
        let mut progress = false;
        while let Some(slot) = t.back.pop_front() {
            t.install_back(slot);
            progress = true;
        }
        // Then the hints, by the same rule: one read below R, or for a key
        // already resident, or with no room free, is let go of.
        while let Some(job) = t.hints.pop_front() {
            if job.ran && !job.failed && job.shape == Shape::Key {
                install_job(&mut t.table, &job);
            }
            t.spent.push_back(job);
            progress = true;
        }
        progress |= t.take_version();
        if let Some(before) = now.0.checked_sub(t.load_wait) {
            while let Some(at) = self
                .tables
                .as_deref_mut()
                .expect(TABLES)
                .park
                .overdue(Timestamp(before))
            {
                self.give_up(at, Why::Wait);
                progress = true;
            }
        }
        self.tables.as_deref_mut().expect(TABLES).wake_starved();
        progress | self.reruns()
    }

    /// Runs again the requests set aside that are ready, oldest first, up to
    /// [`RERUNS_A_TURN`] of them, and until one cannot run now.
    fn reruns(&mut self) -> bool {
        let mut progress = false;
        for _ in 0..RERUNS_A_TURN {
            if self.waits_state() {
                break;
            }
            let Some(at) = self.tables.as_deref_mut().and_then(|t| t.park.next_ready()) else {
                break;
            };
            if !self.rerun(at) {
                break;
            }
            progress = true;
        }
        progress
    }

    /// Runs again the first request of a chain whose loads are in. Returns
    /// false when it cannot run now, back at the front of those ready, and
    /// the turn ends.
    fn rerun(&mut self, at: u32) -> bool {
        loop {
            let t = self.tables.as_deref_mut().expect(TABLES);
            if !t.park.is_used(at) {
                return true;
            }
            let s = t.park.slot(at);
            let writes = s.request.as_ref().is_some_and(Request::writes);
            let needed = s.needed;
            // A request set aside is never refused for room: it waits for it.
            if self.room_for(writes).is_some() || (writes && !self.batch_fits(needed)) {
                self.tables
                    .as_deref_mut()
                    .expect(TABLES)
                    .park
                    .ready_first(at);
                return false;
            }
            let now = self.now;
            let t = self.tables.as_deref_mut().expect(TABLES);
            if !t.reinstall(at, now) {
                return true;
            }
            let s = t.park.slot_mut(at);
            s.needed = 0;
            let request = s.request.take().expect("a request set aside");
            let counted = request.token().is_some();
            if let Request::Timer { id, stamp, .. } = &request
                && t.parked_timers.get(id) == Some(stamp)
            {
                t.parked_timers.remove(id);
            }
            t.running = request.token().cloned();
            let (bytes, key, principal) = t.park.take_caller(at);
            let caller = Caller {
                key: &bytes[..key],
                principal: &bytes[key..principal],
                tenant: &bytes[principal..],
            };
            let result = self.run(&caller, request);
            let t = self.tables.as_deref_mut().expect(TABLES);
            t.running = None;
            t.park.give_caller(at, bytes);
            let Some((aside, back)) = result else {
                self.leave(at, counted);
                return true;
            };
            t.put_back(at, back);
            if let Aside::NoRoom(needed) = aside {
                // The run is lost to the batch, and not counted. It runs
                // again once its record fits, at the latest into the next
                // batch, right after this one goes to the log.
                t.park.slot_mut(at).needed = needed;
                t.park.ready_first(at);
                return false;
            }
            self.stats.misses += 1;
            let s = t.park.slot_mut(at);
            s.runs += 1;
            if s.runs >= RUNS_MAX {
                self.give_up(at, Why::Runs);
                return true;
            }
            if t.read_directly() {
                self.stats.direct_reads += 1;
                continue;
            }
            self.stats.loads += t.ask(at, now);
            return true;
        }
    }

    /// Refuses the first request of a chain, or drops a timer's command,
    /// and the chain's next request takes its place.
    fn give_up(&mut self, at: u32, why: Why) {
        let t = self.tables.as_deref_mut().expect(TABLES);
        let request = t
            .park
            .slot_mut(at)
            .request
            .take()
            .expect("a request set aside");
        let counted = request.token().is_some();
        if let Request::Timer { id, stamp, .. } = &request
            && t.parked_timers.get(id) == Some(stamp)
        {
            t.parked_timers.remove(id);
        }
        self.turn_away(request, why);
        self.leave(at, counted);
    }

    /// Removes the first request of a chain, whose request has its answer:
    /// its loads go back to the pool, and the next request of the chain is
    /// ready to run.
    fn leave(&mut self, at: u32, counted: bool) {
        let t = self.tables.as_deref_mut().expect(TABLES);
        t.release_jobs(at);
        if let Some(next) = t.park.leave(at) {
            t.park.ready(next);
        }
        if counted {
            // Taken when it was set aside, and again with its answer.
            self.taken -= 1;
        }
    }

    /// Ends every subscribe of `token` to `key` that is set aside, waiting
    /// for the rows its `admit` reads or behind another request of its key:
    /// each is refused `NotFound` at once and never put to `admit`, and the
    /// rest of its chain keeps its order (D612). Returns whether there was
    /// one.
    fn end_parked_subscribes(&mut self, token: &T, key: &[u8]) -> bool {
        let mut ended = false;
        loop {
            let Some(t) = self.tables.as_deref_mut() else {
                return ended;
            };
            let found = t.park.find_in_chain(
                key,
                |r| matches!(r, Request::Subscribe { token: theirs, .. } if theirs == token),
            );
            let Some((at, prev)) = found else {
                return ended;
            };
            let request = t
                .park
                .slot_mut(at)
                .request
                .take()
                .expect("a request set aside");
            let theirs = request.into_token().expect("a subscribe has a token");
            if prev == NONE {
                // Its slot may be taken again before the queue of those
                // ready comes to it.
                t.park.unready(at);
                self.leave(at, true);
            } else {
                // Behind the first of its chain, it has never run.
                t.release_jobs(at);
                t.park.unlink(at, prev);
                self.taken -= 1;
            }
            self.refuse(
                theirs,
                Refusal::new(
                    RefusalCode::NotFound,
                    "the subscription was ended before it was admitted",
                ),
            );
            ended = true;
        }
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
        Engine::from_core_in(
            core,
            (),
            Box::new(MemLog::with_max_batch(max)),
            cfg,
            group,
            None,
        )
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

        // A fact over the bound is written, and the buffer gives back the
        // room over the bound and keeps the bound's, so that the next fact
        // near the bound finds its room.
        e.command(2, &Caller::key(b"a"), None, Command::Pad(ENCODED_KEEP + 1));
        assert_eq!(settle(&mut e), 1);
        assert_eq!(e.assigned(), Lsn(2), "the large fact was written");
        let kept = e.encoded.capacity();
        assert_eq!(kept, ENCODED_KEEP, "the fact buffer keeps {kept} bytes");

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

        fn encode_fact(&self, fact: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&fact.to_le_bytes());
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<u64>, zr_core::CodecError> {
            bytes
                .try_into()
                .map(|b| DecodeOutcome::Value(u64::from_le_bytes(b)))
                .map_err(|_| zr_core::CodecError::new("not eight bytes"))
        }

        fn encode_reply(&self, n: &usize, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.resize(out.len() + n, b'r');
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<usize>, zr_core::CodecError> {
            Ok(DecodeOutcome::Value(bytes.len()))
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
        let mut e: Engine<Loud, u64, ()> =
            Engine::from_core_in(core, (), log, cfg, false, None).unwrap();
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

    /// An engine of [`Loud`] on an empty log that takes `max` bytes in one
    /// append.
    fn loud(max: usize) -> Engine<Loud, u64, ()> {
        let cfg = EngineConfig::default();
        let core = Core::new(Arc::new(Loud), 0, cfg.idem_entries, cfg.idem_bytes);
        let log = Box::new(MemLog::with_max_batch(max));
        Engine::from_core_in(core, (), log, cfg, false, None).unwrap()
    }

    /// The buffer each reply is encoded into keeps no more room than the
    /// fact buffer's bound from one command to the next after a reply over
    /// it is written.
    #[test]
    fn the_reply_buffer_keeps_no_more_than_its_bound_after_a_large_reply() {
        let mut e = loud(64 << 20);
        e.command(1, &Caller::key(b"a"), Some(IdemKey(1)), 8);
        assert_eq!(e.assigned(), Lsn(1));
        let kept = e.reply.capacity();
        assert!((8..=ENCODED_KEEP).contains(&kept), "{kept}");

        // A reply over the bound is written, and the buffer gives back the
        // room over the bound and keeps the bound's, so that the next reply
        // near the bound finds its room.
        e.command(2, &Caller::key(b"a"), Some(IdemKey(2)), ENCODED_KEEP + 1);
        assert_eq!(e.assigned(), Lsn(2), "the large reply was written");
        let kept = e.reply.capacity();
        assert_eq!(kept, ENCODED_KEEP, "the reply buffer keeps {kept} bytes");

        // One at the bound keeps it.
        e.command(3, &Caller::key(b"a"), Some(IdemKey(3)), ENCODED_KEEP);
        assert_eq!(e.assigned(), Lsn(3));
        assert_eq!(e.reply.capacity(), ENCODED_KEEP);
    }

    /// And after a reply over it is refused with its record, as too long for
    /// the log.
    #[test]
    fn the_reply_buffer_keeps_no_more_than_its_bound_after_a_refused_reply() {
        let mut e = loud(1 << 20);
        e.command(1, &Caller::key(b"a"), Some(IdemKey(1)), 4 << 20);
        assert_eq!(e.assigned(), Lsn(0), "the record was refused");
        let kept = e.reply.capacity();
        assert!(kept <= ENCODED_KEEP, "the reply buffer keeps {kept} bytes");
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
        Engine::from_core_in(core, (), log, cfg, false, None).unwrap()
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

    struct DiscardLog {
        last: u64,
        flying: Option<u64>,
        max_batch: usize,
    }

    impl DiscardLog {
        fn new(max_batch: usize) -> DiscardLog {
            DiscardLog {
                last: 0,
                flying: None,
                max_batch,
            }
        }
    }

    impl Log for DiscardLog {
        fn last(&self) -> Lsn {
            Lsn(self.last)
        }

        fn first(&self) -> Lsn {
            Lsn(1)
        }

        fn max_batch(&self) -> usize {
            self.max_batch
        }

        fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
            if self.flying.is_some() {
                return Err(LogError::Busy);
            }
            self.last += records.len() as u64;
            self.flying = Some(self.last);
            Ok(())
        }

        fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
            self.flying.take().map(|last| Ok(Lsn(last)))
        }

        fn replay(
            &mut self,
            _from: Lsn,
            _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
        ) -> Result<(), LogError> {
            Ok(())
        }

        fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
            Ok(())
        }

        fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
            Ok(Box::new(DiscardReader))
        }
    }

    struct DiscardReader;

    impl LogReader for DiscardReader {
        fn last(&self) -> Lsn {
            Lsn(0)
        }

        fn read(
            &mut self,
            from: Lsn,
            _max: usize,
            _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
        ) -> Result<Lsn, LogError> {
            Ok(from)
        }

        fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
            Ok(())
        }
    }

    struct PubEcho {
        default_body: usize,
        reply_len: usize,
    }

    impl App for PubEcho {
        type Command = usize;
        type Query = ();
        type Fact = usize;
        type Reply = usize;
        type Answer = ();
        type Rejection = ();
        type State = ();

        fn init(&self, _partition: PartitionId) {}

        fn decide(
            &self,
            _state: &(),
            cmd: &usize,
            _ctx: &DecideCtx<'_>,
            facts: &mut Vec<usize>,
        ) -> Result<usize, ()> {
            facts.push(*cmd);
            Ok(self.reply_len)
        }

        fn apply(&self, _state: &mut (), _fact: &usize, _ctx: &mut zr_core::ApplyCtx<'_>) {}

        fn query(&self, _state: &(), _query: &(), _ctx: &QueryCtx<'_>) {}

        fn publish(&self, key: &[u8], fact: &usize, out: &mut Publish<'_>) {
            let len = if *fact == 0 { self.default_body } else { *fact };
            out.write(key, |w| {
                w.fill(0x5A, len);
            });
        }

        fn encode_fact(&self, fact: &usize, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&(*fact as u64).to_le_bytes());
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<usize>, zr_core::CodecError> {
            let arr: [u8; 8] = bytes
                .try_into()
                .map_err(|_| zr_core::CodecError::new("expected 8 bytes"))?;
            Ok(DecodeOutcome::Value(u64::from_le_bytes(arr) as usize))
        }

        fn encode_reply(&self, reply: &usize, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.resize(out.len() + *reply, b'r');
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<usize>, zr_core::CodecError> {
            Ok(DecodeOutcome::Value(bytes.len()))
        }
    }

    fn drain_idle<A: App>(e: &mut Engine<A, u64, ()>) {
        for _ in 0..1_000 {
            e.tick();
            while e.next_outcome().is_some() {}
            if e.is_idle() {
                return;
            }
        }
        panic!("engine did not become idle");
    }

    #[test]
    fn four_buffers_shrink_after_a_64_mib_record_and_10_000_small_ones() {
        let cfg = EngineConfig::default();
        let keep = cfg.buffer_keep_bytes;
        let mut e: E = Engine::open(
            Arc::new(Ledger),
            (),
            Box::new(DiscardLog::new(128 << 20)),
            None,
            cfg,
        )
        .unwrap();

        e.command(1, &Caller::key(b"a"), None, Command::Pad(64 << 20));
        drain_idle(&mut e);
        assert!(
            e.buffer_bytes() >= 64 << 20,
            "expected >= 64 MiB right after large record, got {}",
            e.buffer_bytes()
        );

        for i in 0..500u64 {
            e.command(10 + i, &Caller::key(b"a"), None, Command::Deposit(1));
            drain_idle(&mut e);
        }
        assert!(
            e.buffer_bytes() >= 64 << 20,
            "buffers shrunk before buffer_shrink_turns ({})",
            e.buffer_bytes()
        );

        for i in 500..10_000u64 {
            e.command(10 + i, &Caller::key(b"a"), None, Command::Deposit(1));
            drain_idle(&mut e);
        }
        assert!(
            e.buffer_bytes() <= keep,
            "buffers kept {} bytes, expected <= {keep}",
            e.buffer_bytes()
        );

        // Same invariant when small records arrive in batches of 64.
        e.command(20_000, &Caller::key(b"a"), None, Command::Pad(64 << 20));
        drain_idle(&mut e);
        assert!(e.buffer_bytes() >= 64 << 20);
        let mut sent = 0u64;
        while sent < 10_000 {
            for _ in 0..64 {
                e.command(30_000 + sent, &Caller::key(b"a"), None, Command::Deposit(1));
                sent += 1;
            }
            drain_idle(&mut e);
        }
        assert!(
            e.buffer_bytes() <= keep,
            "batched buffers kept {} bytes, expected <= {keep}",
            e.buffer_bytes()
        );
    }

    #[test]
    fn publish_body_and_reply_buffers_shrink_without_thrashing_steady_batches() {
        let cfg = EngineConfig {
            buffer_keep_bytes: 128 << 10,
            buffer_shrink_turns: 32,
            idem_bytes: 1024,
            ..EngineConfig::default()
        };
        let keep = cfg.buffer_keep_bytes;
        let mut e: Engine<PubEcho, u64, ()> = Engine::open(
            Arc::new(PubEcho {
                default_body: 32,
                reply_len: 16,
            }),
            (),
            Box::new(DiscardLog::new(32 << 20)),
            None,
            cfg,
        )
        .unwrap();
        e.subscribe(1, b"t");
        drain_idle(&mut e);

        e.command(2, &Caller::key(b"t"), Some(IdemKey(1)), 4 << 20);
        drain_idle(&mut e);
        assert!(e.buffer_bytes() >= 4 << 20);

        for i in 0..32u64 {
            e.command(
                100 + i,
                &Caller::key(b"t"),
                Some(IdemKey(u128::from(i + 2))),
                0,
            );
            drain_idle(&mut e);
        }
        assert!(
            e.buffer_bytes() <= keep,
            "got {}, expected <= {keep}",
            e.buffer_bytes()
        );

        // Steady 80 KiB publish bodies under a 128 KiB target stay warm (>= 80 KiB).
        e.command(500, &Caller::key(b"t"), None, 2 << 20);
        drain_idle(&mut e);
        for i in 0..32u64 {
            e.command(600 + i, &Caller::key(b"t"), None, 80 << 10);
            drain_idle(&mut e);
        }
        assert!(e.buffer_bytes() <= keep);
        assert!(
            e.buffer_bytes() >= 80 << 10,
            "steady window shrunk below its 80 KiB peak: {}",
            e.buffer_bytes()
        );
    }

    #[test]
    fn every_struct_a_command_or_a_push_moves_is_its_size_at_base() {
        assert_eq!(std::mem::size_of::<Outcome<Ledger>>(), 88);
        assert_eq!(std::mem::size_of::<crate::catchup::Parked>(), 56);
        assert_eq!(std::mem::size_of::<Held<Ledger, u64>>(), 128);
    }

    struct MultiPub;

    impl App for MultiPub {
        type Command = (u32, usize);
        type Query = ();
        type Fact = (u32, usize);
        type Reply = ();
        type Answer = ();
        type Rejection = ();
        type State = ();

        fn init(&self, _partition: PartitionId) {}

        fn decide(
            &self,
            _state: &(),
            cmd: &(u32, usize),
            _ctx: &DecideCtx<'_>,
            facts: &mut Vec<(u32, usize)>,
        ) -> Result<(), ()> {
            for i in 0..cmd.0 {
                facts.push((i, cmd.1));
            }
            Ok(())
        }

        fn apply(&self, _state: &mut (), _fact: &(u32, usize), _ctx: &mut zr_core::ApplyCtx<'_>) {}

        fn query(&self, _state: &(), _query: &(), _ctx: &QueryCtx<'_>) {}

        fn publish(&self, key: &[u8], fact: &(u32, usize), out: &mut Publish<'_>) {
            let byte = (fact.0 as u8).wrapping_add(1);
            out.write(key, |w| {
                w.fill(byte, fact.1);
            });
        }

        fn encode_fact(&self, fact: &(u32, usize), _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&fact.0.to_le_bytes());
            out.extend_from_slice(&(fact.1 as u64).to_le_bytes());
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<(u32, usize)>, zr_core::CodecError> {
            let tag: [u8; 4] = bytes[0..4]
                .try_into()
                .map_err(|_| zr_core::CodecError::new("bad tag"))?;
            let len: [u8; 8] = bytes[4..12]
                .try_into()
                .map_err(|_| zr_core::CodecError::new("bad len"))?;
            Ok(DecodeOutcome::Value((
                u32::from_le_bytes(tag),
                u64::from_le_bytes(len) as usize,
            )))
        }

        fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

        fn decode_reply(
            &self,
            _bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<()>, zr_core::CodecError> {
            Ok(DecodeOutcome::Value(()))
        }
    }

    fn collect_pushes<A: App>(e: &mut Engine<A, u64, ()>) -> Vec<(u64, Fact, Bytes)> {
        let mut out = Vec::new();
        while let Some((tok, outcome)) = e.next_outcome() {
            if let Outcome::Push { place, body, .. } = outcome {
                out.push((tok, place.fact(), body));
            }
        }
        out
    }

    #[test]
    fn mid_record_resume_preserves_multi_fact_spans_before_and_after_shrink() {
        let cfg = EngineConfig {
            buffer_keep_bytes: 512,
            buffer_shrink_turns: 1,
            ..EngineConfig::default()
        };
        let mut e: Engine<MultiPub, u64, ()> = Engine::open(
            Arc::new(MultiPub),
            (),
            Box::new(DiscardLog::new(4 << 20)),
            None,
            cfg,
        )
        .unwrap();
        e.subscribe(1, b"t");
        drain_idle(&mut e);

        // Pre-grow publish_buf with a larger record so the next small multi-fact
        // batch triggers `BufTrim::on_flush` shrinking while `last_lsn == assigned`.
        e.command(5, &Caller::key(b"t"), None, (1, 4096));
        drain_idle(&mut e);
        assert!(e.publish_buf.bytes_capacity() >= 4096);

        // Emit 3 distinct facts (bodies 64 bytes each, fitting under buffer_keep_bytes=512).
        e.command(10, &Caller::key(b"t"), None, (3, 64));
        let last_pos = Position {
            partition: 0,
            lsn: e.assigned,
        };
        // Before flush finishes, last_items still hold CachedPublishBody::Span entries.
        assert_eq!(e.last_items.len(), 3);
        assert!(
            e.last_items
                .iter()
                .all(|(_, _, body)| matches!(body, CachedPublishBody::Span(_)))
        );

        let before_cases = [
            (
                20u64,
                Mark::new(Place::new(last_pos, Fact::UNTOLD), None),
                vec![0u32, 1, 2],
            ),
            (
                21u64,
                Mark::new(Place::new(last_pos, Fact::index(0)), None),
                vec![1u32, 2],
            ),
            (
                22u64,
                Mark::new(Place::new(last_pos, Fact::index(1)), None),
                vec![2u32],
            ),
        ];
        // Enqueue all mid-record resumes while `last_items` still hold Span entries.
        // (`register_after` accepts `Fact::UNTOLD` directly, matching the internal path.)
        for (tok, mark, _) in &before_cases {
            if mark.fact().is_untold() {
                e.register_after(*tok, b"t", *mark, Promise::Durable, None, None);
            } else {
                e.subscribe_after(*tok, b"t", *mark);
            }
        }
        assert!(
            e.last_items
                .iter()
                .all(|(_, _, body)| matches!(body, CachedPublishBody::Span(_)))
        );

        // Flush so the held pushes release and buffer_shrink_turns == 1 shrinks
        // `publish_buf`, materializing remaining spans into `Shared`.
        let mut before_got: HashMap<u64, Vec<u32>> = HashMap::new();
        for _ in 0..1_000 {
            e.tick();
            for (tok, fact, body) in collect_pushes(&mut e) {
                let idx = fact.as_index().unwrap() as usize;
                assert_eq!(body.len(), 64);
                assert!(body.iter().all(|&b| b == (idx as u8) + 1));
                before_got.entry(tok).or_default().push(idx as u32);
            }
            if e.is_idle() {
                break;
            }
        }
        for (tok, _, expected) in before_cases {
            assert_eq!(before_got.get(&tok).cloned().unwrap_or_default(), expected);
            e.unsubscribe(tok, b"t");
        }
        drain_idle(&mut e);
        assert_eq!(e.last_lsn, last_pos.lsn);
        assert!(
            e.last_items
                .iter()
                .all(|(_, _, body)| matches!(body, CachedPublishBody::Shared(_)))
        );

        let after_cases = [
            (
                30u64,
                Mark::new(Place::new(last_pos, Fact::UNTOLD), None),
                vec![0u32, 1, 2],
            ),
            (
                31u64,
                Mark::new(Place::new(last_pos, Fact::index(0)), None),
                vec![1u32, 2],
            ),
            (
                32u64,
                Mark::new(Place::new(last_pos, Fact::index(1)), None),
                vec![2u32],
            ),
        ];
        for (tok, mark, expected) in after_cases {
            if mark.fact().is_untold() {
                e.register_after(tok, b"t", mark, Promise::Durable, None, None);
            } else {
                e.subscribe_after(tok, b"t", mark);
            }
            e.tick();
            let pushes = collect_pushes(&mut e);
            let got: Vec<u32> = pushes
                .into_iter()
                .filter(|(t, _, _)| *t == tok)
                .map(|(_, fact, body)| {
                    let idx = fact.as_index().unwrap() as usize;
                    assert_eq!(body.len(), 64);
                    assert!(body.iter().all(|&b| b == (idx as u8) + 1));
                    idx as u32
                })
                .collect();
            assert_eq!(got, expected);
            e.unsubscribe(tok, b"t");
            drain_idle(&mut e);
        }
    }

    #[test]
    fn durable_and_settled_subscribers_both_receive_multi_fact_payloads() {
        let mut e: Engine<MultiPub, u64, ()> = Engine::open(
            Arc::new(MultiPub),
            (),
            Box::new(DiscardLog::new(4 << 20)),
            None,
            EngineConfig::default(),
        )
        .unwrap();
        e.subscribe_with(1, b"t", Promise::Durable);
        e.subscribe_with(2, b"t", Promise::Replicated);
        drain_idle(&mut e);
        assert!(e.subs.contains(b"t", &1));
        assert!(e.mem_subs.contains(b"t", &2));

        e.command(10, &Caller::key(b"t"), None, (2, 32));
        let mut durable = Vec::new();
        let mut settled = Vec::new();
        for _ in 0..1_000 {
            e.tick();
            for (tok, fact, body) in collect_pushes(&mut e) {
                let idx = fact.as_index().unwrap() as usize;
                assert_eq!(body.len(), 32);
                assert!(body.iter().all(|&b| b == (idx as u8) + 1));
                if tok == 1 {
                    durable.push(idx);
                } else if tok == 2 {
                    settled.push(idx);
                }
            }
            if e.is_idle() {
                break;
            }
        }
        assert_eq!(durable, vec![0, 1]);
        assert_eq!(settled, vec![0, 1]);
    }
}
