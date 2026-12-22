//! The application: commands in, facts out.

use std::fmt;
use std::io;
use std::iter::FusedIterator;

use crate::error::{CodecError, Refusal};
use crate::ids::{Lsn, PartitionId, Position, Timestamp};
#[cfg(doc)]
use crate::ids::{PartitionRule, Partitioner};
use crate::state::{ReadSet, StateRead, StateWrite, TableSpec, no_tables, no_tables_mut};

#[cfg(doc)]
use crate::state::NotLoaded;
use crate::store::BlobRef;

/// An application built on the engine.
///
/// One type implements this trait for the whole application, and the engine
/// is generic over it, so every call on the hot path is a direct call. The
/// partition's tables ([`App::tables`]) are reached through trait objects in
/// the contexts, one indirect call each.
///
/// The rules the engine keeps for you:
///
/// * `decide` and `apply` for one partition never run at the same time, and
///   commands for one key are decided in the order they arrived.
/// * A reply is released only after the facts behind it are durable.
/// * A command that carries an [`IdemKey`](crate::IdemKey) the partition
///   still remembers is not decided again; the stored reply is returned.
/// * `apply` is how state is built whenever a record is applied from the log
///   (after a restart, on every replica's standby, in the snapshot follower,
///   and in the standby copy a backup is promoted with, where
///   [`ApplyCtx::replay`] is `true`, whereas `replay` is `false` only on the
///   primary that decided the record). It must depend only on the state, the
///   fact, the context's deterministic fields (`lsn`, `at`, `key`), and the
///   records the fact names ahead ([`App::apply_reads`]), and must make the
///   same state, timer, and table changes whatever `ctx.replay` is.
/// * A run of `decide` or `query` that reads data not in memory is
///   discarded with all it returned, and runs again once the data is in
///   ([`NotLoaded`](crate::NotLoaded)). Commands for other keys go on
///   meanwhile, so a command set aside so is decided after commands for
///   other keys that arrived after it.
pub trait App: Send + Sync + Sized + 'static {
    /// A request to change state.
    type Command: Send + 'static;
    /// A request to read state.
    type Query: Send + 'static;
    /// Something that happened. Facts are what the log stores.
    type Fact: Send + 'static;
    /// What the caller gets back when a command is accepted.
    type Reply: Send + 'static;
    /// What the caller gets back from a query.
    type Answer: Send + 'static;
    /// What the caller gets back when a command is turned down.
    type Rejection: Send + 'static;
    /// The in-memory state of one partition.
    type State: Send + 'static;

    /// The state of an empty partition.
    fn init(&self, partition: PartitionId) -> Self::State;

    /// Decides a command: push the facts it causes onto `facts` and return
    /// the reply, or reject it.
    ///
    /// Must not do I/O, read a clock or use randomness. Everything it may
    /// depend on is in `state`, `command` and `ctx`.
    ///
    /// Implementations must bound what they produce — the number and encoded
    /// size of facts pushed onto `facts`, and the encoded size of the reply —
    /// by the command they were given and within the log's append limit. The
    /// engine checks record size before appending each encoded fact and stops
    /// once a fact would cross the limit, so an unbounded `decide` still pays
    /// to allocate and encode up to one fact past that limit before refusal.
    fn decide(
        &self,
        state: &Self::State,
        command: &Self::Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection>;

    /// Folds one fact into the state.
    ///
    /// Must make the exact same changes to `state`, `ctx.timers`, and
    /// `ctx.store` whether [`ApplyCtx::replay`] is `true` or `false`, using
    /// `ctx.replay` only for effects outside the partition.
    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>);

    /// Answers a query from the state.
    ///
    /// The state holds every fact decided so far, whether or not its record
    /// has reached the disk yet. The engine holds the answer back until all
    /// of them are durable, so a caller never sees an answer built on
    /// something that could still be lost.
    fn query(&self, state: &Self::State, query: &Self::Query, ctx: &QueryCtx<'_>) -> Self::Answer;

    /// Says which topics and bodies subscribers are sent when `fact` is
    /// recorded under routing key `key`. Write zero or more `(topic, body)`
    /// pairs to `out`; the default publishes nothing.
    ///
    /// An application that publishes under the command's routing key names
    /// `key` as the topic. A fact that updates more than one table or stream
    /// within the same placement scope may emit multiple topics.
    ///
    /// Two rules govern emitted topics:
    ///
    /// * The topics and bodies must depend on `key` and `fact` alone. `publish`
    ///   is called again on the same fact, decoded from the log, whenever a
    ///   subscriber catches up, on whichever replica serves it, after a restart
    ///   and under a later version of the application.
    /// * Each topic's placement key under the partition's [`PartitionRule`]
    ///   must equal `key`'s placement key byte for byte (at most
    ///   [`PartitionRule::MAX_PLACEMENT_KEY_LEN`] bytes under
    ///   [`PartitionRule::Prefix`], or the exact routing key under
    ///   [`PartitionRule::WholeKey`]). Any topic that fails the check or whose
    ///   placement key is invalid is dropped and counted instead of published.
    ///
    /// On the partition thread, this is skipped when no subscription and no
    /// catch-up is active on the partition. Items emitted for a fact are sent
    /// once the fact is durable (under relaxed durability, at once), in
    /// emission order, and carry the fact's index in the record; resuming after
    /// that fact index skips all items emitted for that fact and resumes at the
    /// next fact.
    fn publish(&self, _key: &[u8], _fact: &Self::Fact, _out: &mut Publish<'_>) {}

    /// Turns a due timer into a command. Returning `None` drops the timer.
    fn on_timer(&self, _state: &Self::State, _timer: &Timer) -> Option<Self::Command> {
        None
    }

    /// Returns an overriding partition for `placement_key`, or `None` to fall
    /// back to the partitioner's default hash placement.
    ///
    /// Called on the calling thread before the routing hash is used. It must
    /// answer from memory without blocking or doing I/O. An out-of-range
    /// partition identifier (greater than or equal to the partition count) is
    /// ignored by [`Partitioner::route_for`] and falls back to the default
    /// hash. The default returns `None`.
    ///
    /// `route_key` is neither persisted in `partitions` nor exchanged or
    /// checked in client or replica link hellos. An override must therefore
    /// return the same partition across restarts, upgrades, and every replica
    /// in the group for the life of the data (except across a coordinated
    /// state migration).
    #[inline]
    fn route_key(&self, _placement_key: &[u8]) -> Option<PartitionId> {
        None
    }

    /// Decides whether `caller` may subscribe to `key` starting after `after`,
    /// running on the partition thread in order with commands.
    ///
    /// Every subscribe and resume that comes over the network is put to it.
    /// `caller` is the principal the gateway's checks gave the request, and
    /// is empty when none did: with no authentication check, or with one that
    /// lets a message without a credential in, as
    /// `TokenAuth::allow_anonymous(true)` does. An application that guards
    /// keys here must therefore refuse the empty caller where anonymous
    /// clients are not to follow. Only the embedding program's own
    /// subscriptions made without a caller (`Handle::subscribe` and
    /// `Handle::subscribe_after` in `zero-rs-runtime`) are not put to it;
    /// `Handle::subscribe_as` is.
    ///
    /// `state` and `store` reflect every record decided so far on this
    /// partition. An application that declares kernel tables
    /// ([`App::tables`]) reads them through `store`; a read that returns
    /// [`NotLoaded`] causes the engine to discard this run, load the missing
    /// rows, park the subscribe in `key`'s chain, and call `admit` again once
    /// they are in memory.
    ///
    /// The default returns [`Admit::Yes`].
    fn admit(
        &self,
        _state: &Self::State,
        _key: &[u8],
        _caller: &[u8],
        _after: Option<Lsn>,
        _store: &dyn StateRead,
    ) -> Admit {
        Admit::Yes
    }

    // ---- the blobs facts name

    /// Whether [`App::blob_refs`] says which blobs the facts name.
    ///
    /// When it does and the blob store can stage, the runtime keeps an
    /// upload only if a committed fact names it in time: an upload is staged
    /// with an expiry, a follower pins every blob a committed fact names,
    /// and a staged blob is removed once it has expired unpinned. A fact
    /// must be decided no later than the expiry of every staged blob it
    /// names; the runtime's documentation says how long that is.
    ///
    /// The default is `false`: every upload is kept for good, and
    /// `blob_refs` is never called.
    const TRACKS_BLOBS: bool = false;

    /// Pushes onto `out` the name of every blob `fact` names.
    ///
    /// Called on a follower thread for each committed fact, and again for
    /// the same fact after a restart, when [`App::TRACKS_BLOBS`] is `true`.
    /// A blob that is named here and not stored is reported. The default
    /// names none.
    fn blob_refs(&self, _fact: &Self::Fact, _out: &mut Vec<BlobRef>) {}

    // ---- what the log and the snapshot store hold

    /// Encodes a fact for the log, given the record's placement and log
    /// position in `ctx`.
    fn encode_fact(&self, fact: &Self::Fact, ctx: &CodecCtx<'_>, out: &mut Vec<u8>);
    /// Decodes a fact read from the log at `ctx`.
    ///
    /// Returns [`DecodeOutcome::Value`] for a decoded fact,
    /// [`DecodeOutcome::Erased`] when the item's key was tombstoned by a later
    /// committed erasure record, or [`CodecError`] on corruption or invalid
    /// context.
    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError>;

    /// Whether [`App::encode_fact`] seals stored fact bytes (for example when
    /// wrapped in `zero-rs-seal::Sealed`), requiring [`App::open_fact_bytes`]
    /// to recover plaintext fact bytes for WAL observers.
    fn has_sealed_facts(&self) -> bool {
        false
    }

    /// Opens a stored fact slice read from the log at `ctx` into the
    /// application's plaintext encoded fact bytes for WAL observers.
    ///
    /// By default, facts in the log are already in plaintext (`bytes.to_vec()`).
    /// Encryption wrappers such as `zero-rs-seal::Sealed` override this to
    /// authenticate and decrypt `bytes` into the wrapped application's
    /// plaintext encoded fact bytes (or [`DecodeOutcome::Erased`]).
    fn open_fact_bytes(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Vec<u8>>, CodecError> {
        Ok(DecodeOutcome::Value(bytes.to_vec()))
    }
    /// Encodes a reply for the log at `ctx`, which keeps it so that a repeated
    /// command gets the same reply. Server mode sends clients what
    /// [`App::encode_client_reply`] writes, which by default is the same.
    fn encode_reply(&self, reply: &Self::Reply, ctx: &CodecCtx<'_>, out: &mut Vec<u8>);
    /// Decodes a stored reply for a repeated command originally recorded at
    /// `ctx`.
    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Reply>, CodecError>;

    /// Writes a snapshot of [`App::State`] covering `ctx` to `out` and returns
    /// `true`, or returns `false` if this application does not support
    /// snapshots. Without snapshots a restart replays the whole log.
    ///
    /// It covers `State` only: the tables are the kernel's to keep. An
    /// application that declares tables must return `true`, if only with
    /// an empty snapshot, and a start is refused otherwise, because without
    /// it no checkpoint could be taken and the log could never be released.
    fn snapshot(&self, _state: &Self::State, _ctx: SnapshotCtx, _out: &mut Vec<u8>) -> bool {
        false
    }
    /// Rebuilds [`App::State`] from a snapshot written by [`App::snapshot`]
    /// for `ctx`.
    fn restore(&self, _bytes: &[u8], _ctx: SnapshotCtx) -> Result<Self::State, CodecError> {
        Err(CodecError::unsupported())
    }

    /// Names the placement key cryptographically erased by `fact`, if `fact`
    /// is an erasure record committed at `q`. The default returns `None`.
    fn erases<'a>(&self, _fact: &'a Self::Fact) -> Option<&'a [u8]> {
        None
    }

    // ---- the tables the kernel keeps

    /// The partition's tables. Called once, at start; the default is none.
    ///
    /// A table's id, its kind, its filters' bits a key and its mark
    /// `appended` are fixed when it is first recorded. A table may be added
    /// later; a start that finds a recorded table missing, or one of those
    /// changed, is refused.
    fn tables(&self) -> &[TableSpec] {
        &[]
    }

    /// Names the keys and ranges that `decide` is likely to read for
    /// `command`, routed by `key`, so that they are loaded before its turn.
    ///
    /// A hint: a wrong one costs time, never correctness. It is called on
    /// the thread that received the command, and once more on the partition
    /// thread when a run of `decide` misses. The default names nothing.
    fn prefetch(&self, _command: &Self::Command, _key: &[u8], _reads: &mut ReadSet) {}

    /// Names what `query` is likely to read, as [`App::prefetch`] does for a
    /// command.
    fn prefetch_query(&self, _query: &Self::Query, _key: &[u8], _reads: &mut ReadSet) {}

    /// Names what [`App::admit`] is likely to read for `key` and `caller`, as
    /// [`App::prefetch`] does for a command.
    fn prefetch_admit(&self, _key: &[u8], _caller: &[u8], _reads: &mut ReadSet) {}

    /// Names the records `apply` reads for `fact`, through
    /// [`StateWrite::named`].
    ///
    /// Not a hint: `named` on a key not named here is a fault of the
    /// application. At most [`limits::FACT_NAMED`](crate::limits::FACT_NAMED)
    /// keys a fact, and [`limits::RECORD_NAMED`](crate::limits::RECORD_NAMED)
    /// distinct keys a record, in tables marked
    /// [`TableSpec::read_by_apply`], by key only. The default names none.
    fn apply_reads(&self, _fact: &Self::Fact, _reads: &mut ReadSet) {}

    /// Declares the timers `apply` sets or cancels for `fact` under routing
    /// key `key`, so the engine can check partition timer limits before
    /// encoding the record or calling `apply`.
    ///
    /// Reporting via [`TimerPlan::set`] and [`TimerPlan::cancel`] passes only
    /// identifiers and byte counts (no allocations) and keeps the partition
    /// healthy if a command is refused for passing a timer limit. The default
    /// declares none; timers set inside `apply` without being declared here
    /// are still enforced against the engine's timer limits when applied,
    /// but `apply` has changed the state by then. For an application without
    /// tables, that record is refused and its partition stops, with a reason
    /// that names the limit; one with tables takes its state again from its
    /// standby. An application whose timers clients can drive declares them
    /// here.
    fn apply_timers(&self, _fact: &Self::Fact, _key: &[u8], _timers: &mut TimerPlan) {}

    // ---- what crosses the network (server mode only)

    /// Decodes a command that arrived through the gateway. `name` is the
    /// command's name as the protocol binding gave it; it may be empty.
    fn decode_command(&self, _name: &str, _payload: &[u8]) -> Result<Self::Command, CodecError> {
        Err(CodecError::unsupported())
    }
    /// Decodes a query that arrived through the gateway.
    fn decode_query(&self, _name: &str, _payload: &[u8]) -> Result<Self::Query, CodecError> {
        Err(CodecError::unsupported())
    }
    /// Encodes a reply for the network. By default it is what
    /// [`App::encode_reply`] writes for the log. An application whose stored
    /// form is not for clients, such as one that encrypts what it stores,
    /// writes the client's form here.
    fn encode_client_reply(&self, reply: &Self::Reply, out: &mut Vec<u8>) {
        let ctx = CodecCtx::new(
            0,
            b"",
            Position {
                partition: 0,
                lsn: Lsn::ZERO,
            },
        );
        self.encode_reply(reply, &ctx, out)
    }
    /// Encodes an answer for the network.
    fn encode_answer(&self, _answer: &Self::Answer, _out: &mut Vec<u8>) {}
    /// Encodes a rejection for the network.
    fn encode_rejection(&self, _rejection: &Self::Rejection, _out: &mut Vec<u8>) {}
}

/// What a decider may know besides the state and the command.
///
/// Built with [`DecideCtx::new`], so that a field added later is not a
/// break; its fields may then be set one by one.
#[derive(Clone)]
#[non_exhaustive]
pub struct DecideCtx<'a> {
    /// The time stamped on this command's record. The runtime reads it from
    /// its clock after the command was put in the partition's queue, so a
    /// time reckoned from it, as a timer's due time, is no earlier than one
    /// reckoned on the same clock from when the command was sent.
    pub now: Timestamp,
    /// The partition deciding the command.
    pub partition: PartitionId,
    /// The position the command's record gets if it is accepted. It is unique
    /// and increasing, so it can seed identifiers.
    ///
    /// A run that misses is discarded with everything made from it, the
    /// hook's command included; only the run that is recorded counts.
    pub lsn: Lsn,
    /// The routing key the command arrived with.
    pub key: &'a [u8],
    /// Who sent it, as a check slot established. Empty when unknown.
    pub principal: &'a [u8],
    /// The tenant, as a check slot established. Empty when unknown.
    pub tenant: &'a [u8],
    /// The partition's tables, as the engine holds them in memory. An
    /// application that declares no table has a store with none.
    pub store: &'a dyn StateRead,
}

impl<'a> DecideCtx<'a> {
    /// A context with a store that has no table.
    pub fn new(
        now: Timestamp,
        partition: PartitionId,
        lsn: Lsn,
        key: &'a [u8],
        principal: &'a [u8],
        tenant: &'a [u8],
    ) -> DecideCtx<'a> {
        DecideCtx {
            now,
            partition,
            lsn,
            key,
            principal,
            tenant,
            store: no_tables(),
        }
    }

    /// The same context, reading the tables through `store`.
    pub fn with_store(mut self, store: &'a dyn StateRead) -> DecideCtx<'a> {
        self.store = store;
        self
    }
}

impl fmt::Debug for DecideCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecideCtx")
            .field("now", &self.now)
            .field("partition", &self.partition)
            .field("lsn", &self.lsn)
            .field("key", &self.key)
            .field("principal", &self.principal)
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

/// Decision returned by [`App::admit`] when a caller opens an authenticated
/// subscription.
///
/// ```compile_fail,E0004
/// use zero_rs_core::Admit;
///
/// fn check(admit: Admit) -> u8 {
///     match admit {
///         Admit::Yes => 0,
///         Admit::From(_) => 1,
///         Admit::Refuse(_) => 2,
///     }
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Admit {
    /// Admit the subscription as requested (live when `after` is `None`, or
    /// resuming after the caller's mark when `after` is `Some`).
    Yes,
    /// Admit the subscription and resume after whole-record position `Lsn` on
    /// this partition instead of the caller's requested position.
    From(Lsn),
    /// Refuse the subscription with the given [`Refusal`].
    Refuse(Refusal),
}

/// Primary-only request recorded during [`App::apply`] to end active
/// subscriptions and in-flight catch-ups under a placement key after the
/// current record's items have been emitted.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SubscriptionEnd {
    /// Placement key whose subscriptions should end (exact routing key under
    /// [`PartitionRule::WholeKey`], or prefix under [`PartitionRule::Prefix`]).
    pub placement_key: Vec<u8>,
    /// When `Some`, end only subscriptions [`App::admit`] judged with an
    /// exact-matching caller: an empty caller matches the network
    /// subscriptions no check named a principal for. The embedding program's
    /// own subscriptions made without a caller are never matched. When
    /// `None`, end every subscription under `placement_key`.
    pub caller: Option<Vec<u8>>,
    /// Refusal delivered after every item up to and including the current
    /// record has been sent.
    pub refusal: Refusal,
}

impl SubscriptionEnd {
    /// Creates a request ending every subscription under `placement_key`.
    pub fn all(placement_key: impl Into<Vec<u8>>, refusal: Refusal) -> SubscriptionEnd {
        SubscriptionEnd {
            placement_key: placement_key.into(),
            caller: None,
            refusal,
        }
    }

    /// Creates a request ending only subscriptions under `placement_key` opened
    /// with an exact-matching `caller`.
    pub fn for_caller(
        placement_key: impl Into<Vec<u8>>,
        caller: impl Into<Vec<u8>>,
        refusal: Refusal,
    ) -> SubscriptionEnd {
        SubscriptionEnd {
            placement_key: placement_key.into(),
            caller: Some(caller.into()),
            refusal,
        }
    }
}

/// What `apply` may know and do besides changing the state.
///
/// Built with [`ApplyCtx::new`], so that a field added later is not a
/// break.
#[non_exhaustive]
pub struct ApplyCtx<'a> {
    /// The position of the record the fact is in.
    pub lsn: Lsn,
    /// The time stamped on that record.
    pub at: Timestamp,
    /// The routing key of the command that caused the fact.
    pub key: &'a [u8],
    /// True whenever the record is applied from the log (after a restart, on
    /// a replica's standby, in the snapshot follower, and in the standby copy
    /// a backup is promoted with); false only on the primary that decided the
    /// record.
    ///
    /// [`App::apply`] must make the same state, timer, and table changes
    /// whatever `replay` is, using `replay` only for effects outside the
    /// partition.
    pub replay: bool,
    /// The partition's durable timers.
    pub timers: &'a mut dyn TimerOps,
    /// The partition's tables, to write. It reads only what the fact named
    /// ahead ([`App::apply_reads`]). An application that declares no table
    /// has a store with none.
    pub store: &'a mut dyn StateWrite,
    /// Primary-only sink for subscription end requests; `None` whenever
    /// `replay` is `true` (log replay, standbys, and followers) so calls do
    /// nothing without allocating.
    sub_ends: Option<&'a mut Vec<SubscriptionEnd>>,
}

impl<'a> ApplyCtx<'a> {
    /// A context with a store that has no table.
    pub fn new(
        lsn: Lsn,
        at: Timestamp,
        key: &'a [u8],
        replay: bool,
        timers: &'a mut dyn TimerOps,
    ) -> ApplyCtx<'a> {
        ApplyCtx {
            lsn,
            at,
            key,
            replay,
            timers,
            store: no_tables_mut(),
            sub_ends: None,
        }
    }

    /// The same context, writing the tables through `store`.
    pub fn with_store(mut self, store: &'a mut dyn StateWrite) -> ApplyCtx<'a> {
        self.store = store;
        self
    }

    /// The same context, recording primary-only subscription end requests into
    /// `ends`. Ignored when [`ApplyCtx::replay`] is `true`.
    pub fn with_subscription_ends(mut self, ends: &'a mut Vec<SubscriptionEnd>) -> ApplyCtx<'a> {
        if !self.replay {
            self.sub_ends = Some(ends);
        }
        self
    }

    /// Requests that the primary end every active subscription and in-flight
    /// catch-up under `placement_key` with `refusal`, after emitting every item
    /// up to and including the current record.
    ///
    /// Acts on the primary that decided the record only and is not replicated
    /// state: calls when [`ApplyCtx::replay`] is `true` (restart, standbys,
    /// and followers) or without a sink are ignored without allocating.
    pub fn end_subscriptions(&mut self, placement_key: &[u8], refusal: Refusal) {
        if self.replay {
            return;
        }
        if let Some(ends) = &mut self.sub_ends {
            ends.push(SubscriptionEnd::all(placement_key.to_vec(), refusal));
        }
    }

    /// Requests that the primary end every active subscription and in-flight
    /// catch-up under `placement_key` that [`App::admit`] judged with an
    /// exact-matching `caller`, delivering `refusal` after every item up to
    /// and including the current record.
    ///
    /// A network subscribe that no check named a principal for was judged as
    /// the empty caller, so an empty `caller` ends those. The embedding
    /// program's own subscriptions made without a caller (`Handle::subscribe`
    /// and `Handle::subscribe_after`) were not judged and are never matched.
    /// Acts on the primary that decided the record only and is not replicated
    /// state: calls when [`ApplyCtx::replay`] is `true` (restart, standbys,
    /// and followers) or without a sink are ignored without allocating.
    pub fn end_subscriptions_for(&mut self, placement_key: &[u8], caller: &[u8], refusal: Refusal) {
        if self.replay {
            return;
        }
        if let Some(ends) = &mut self.sub_ends {
            ends.push(SubscriptionEnd::for_caller(
                placement_key.to_vec(),
                caller.to_vec(),
                refusal,
            ));
        }
    }
}

impl fmt::Debug for ApplyCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplyCtx")
            .field("lsn", &self.lsn)
            .field("at", &self.at)
            .field("key", &self.key)
            .field("replay", &self.replay)
            .finish_non_exhaustive()
    }
}

/// What a query may know besides the state.
///
/// Built with [`QueryCtx::new`], so that a field added later is not a
/// break; its fields may then be set one by one.
#[derive(Clone)]
#[non_exhaustive]
pub struct QueryCtx<'a> {
    /// The partition answering.
    pub partition: PartitionId,
    /// The position of the last record decided. The state reflects exactly
    /// this, and the answer is released once it is durable.
    pub lsn: Lsn,
    /// The routing key the query arrived with.
    pub key: &'a [u8],
    /// Who asked, as a check slot established. Empty when unknown.
    pub principal: &'a [u8],
    /// The tenant, as a check slot established. Empty when unknown.
    pub tenant: &'a [u8],
    /// The partition's tables, as the engine holds them in memory. An
    /// application that declares no table has a store with none.
    pub store: &'a dyn StateRead,
}

impl<'a> QueryCtx<'a> {
    /// A context with a store that has no table.
    pub fn new(
        partition: PartitionId,
        lsn: Lsn,
        key: &'a [u8],
        principal: &'a [u8],
        tenant: &'a [u8],
    ) -> QueryCtx<'a> {
        QueryCtx {
            partition,
            lsn,
            key,
            principal,
            tenant,
            store: no_tables(),
        }
    }

    /// The same context, reading the tables through `store`.
    pub fn with_store(mut self, store: &'a dyn StateRead) -> QueryCtx<'a> {
        self.store = store;
        self
    }
}

impl fmt::Debug for QueryCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueryCtx")
            .field("partition", &self.partition)
            .field("lsn", &self.lsn)
            .field("key", &self.key)
            .field("principal", &self.principal)
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

/// Record placement and log position context for fact and reply codecs and
/// sealing wrappers.
///
/// Built outside this crate with [`CodecCtx::new`], so that a field added
/// later is not a breaking change.
///
/// ```
/// use zero_rs_core::{CodecCtx, Lsn, Position};
///
/// let pos = Position { partition: 2, lsn: Lsn(41) };
/// let ctx = CodecCtx::new(2, b"acme/order/1", pos);
/// assert_eq!(ctx.partition(), 2);
/// assert_eq!(ctx.key(), b"acme/order/1");
/// assert_eq!(ctx.position(), pos);
/// assert_eq!(ctx.lsn(), Lsn(41));
/// ```
///
/// ```compile_fail,E0639
/// use zero_rs_core::{CodecCtx, Lsn, Position};
///
/// let _ = CodecCtx {
///     partition: 0,
///     key: b"k",
///     position: Position { partition: 0, lsn: Lsn(1) },
/// };
/// ```
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CodecCtx<'a> {
    /// The partition holding the record.
    pub partition: PartitionId,
    /// The routing key of the record.
    pub key: &'a [u8],
    /// The record's position in the log.
    pub position: Position,
    /// Zero-based index of this fact within its record (`0` for replies and
    /// single-fact contexts).
    pub fact_index: u32,
    /// Total number of facts in this record (`1` for replies and default
    /// single-fact contexts).
    pub fact_count: u32,
}

impl<'a> CodecCtx<'a> {
    /// Creates a codec context for a record on `partition` under routing key
    /// `key` at log `position`, defaulting to `(fact_index = 0, fact_count = 1)`.
    #[inline]
    pub const fn new(partition: PartitionId, key: &'a [u8], position: Position) -> CodecCtx<'a> {
        CodecCtx {
            partition,
            key,
            position,
            fact_index: 0,
            fact_count: 1,
        }
    }

    /// Returns the same context bound to `(fact_index, fact_count)` within the
    /// enclosing record.
    #[inline]
    pub const fn with_fact_position(mut self, fact_index: u32, fact_count: u32) -> CodecCtx<'a> {
        self.fact_index = fact_index;
        self.fact_count = fact_count;
        self
    }

    /// The partition holding the record.
    #[inline]
    pub const fn partition(&self) -> PartitionId {
        self.partition
    }

    /// The routing key of the record.
    #[inline]
    pub const fn key(&self) -> &'a [u8] {
        self.key
    }

    /// The record's position in the log.
    #[inline]
    pub const fn position(&self) -> Position {
        self.position
    }

    /// The record's log sequence number (`self.position.lsn`).
    #[inline]
    pub const fn lsn(&self) -> Lsn {
        self.position.lsn
    }

    /// Zero-based index of this fact within its record.
    #[inline]
    pub const fn fact_index(&self) -> u32 {
        self.fact_index
    }

    /// Total number of facts in this record.
    #[inline]
    pub const fn fact_count(&self) -> u32 {
        self.fact_count
    }
}

/// Partition and log position context for snapshot codecs and sealing wrappers.
///
/// Built outside this crate with [`SnapshotCtx::new`], so that a field added
/// later is not a breaking change.
///
/// ```
/// use zero_rs_core::{Lsn, Position, SnapshotCtx};
///
/// let pos = Position { partition: 3, lsn: Lsn(500) };
/// let ctx = SnapshotCtx::new(3, pos);
/// assert_eq!(ctx.partition(), 3);
/// assert_eq!(ctx.position(), pos);
/// assert_eq!(ctx.lsn(), Lsn(500));
/// ```
///
/// ```compile_fail,E0639
/// use zero_rs_core::{Lsn, Position, SnapshotCtx};
///
/// let _ = SnapshotCtx {
///     partition: 0,
///     position: Position { partition: 0, lsn: Lsn(1) },
/// };
/// ```
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SnapshotCtx {
    /// The partition that owns the snapshot.
    pub partition: PartitionId,
    /// The newest log position included in the snapshot.
    pub position: Position,
}

impl SnapshotCtx {
    /// Creates a snapshot context for `partition` covering through `position`.
    #[inline]
    pub const fn new(partition: PartitionId, position: Position) -> SnapshotCtx {
        SnapshotCtx {
            partition,
            position,
        }
    }

    /// The partition that owns the snapshot.
    #[inline]
    pub const fn partition(&self) -> PartitionId {
        self.partition
    }

    /// The newest log position included in the snapshot.
    #[inline]
    pub const fn position(&self) -> Position {
        self.position
    }

    /// The snapshot's log sequence number (`self.position.lsn`).
    #[inline]
    pub const fn lsn(&self) -> Lsn {
        self.position.lsn
    }
}

/// Outcome of decoding a stored fact or reply that may have been
/// cryptographically erased by a later committed erasure record.
///
/// Marked `#[non_exhaustive]` so additional outcomes can be introduced without
/// breaking downstream `match` expressions.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeOutcome<T> {
    /// The stored item opened and decoded normally.
    Value(T),
    /// The stored item's encryption key was tombstoned by an erasure record
    /// committed at `by` (strictly after the item's own position on the same
    /// partition).
    Erased {
        /// Position of the committed erasure record.
        by: Position,
    },
}

impl<T> DecodeOutcome<T> {
    /// Returns `true` when this outcome holds a decoded value.
    #[inline]
    pub const fn is_value(&self) -> bool {
        matches!(self, DecodeOutcome::Value(_))
    }

    /// Returns `true` when this outcome indicates cryptographic erasure.
    #[inline]
    pub const fn is_erased(&self) -> bool {
        matches!(self, DecodeOutcome::Erased { .. })
    }

    /// Returns the erasure record's position if erased, or `None` for a value.
    #[inline]
    pub const fn erased_by(&self) -> Option<Position> {
        match self {
            DecodeOutcome::Value(_) => None,
            DecodeOutcome::Erased { by } => Some(*by),
        }
    }

    /// Extracts the decoded value, discarding any erasure marker.
    #[inline]
    pub fn into_value(self) -> Option<T> {
        match self {
            DecodeOutcome::Value(value) => Some(value),
            DecodeOutcome::Erased { .. } => None,
        }
    }

    /// Borrows the inner value, preserving any erasure position.
    #[inline]
    pub const fn as_ref(&self) -> DecodeOutcome<&T> {
        match self {
            DecodeOutcome::Value(value) => DecodeOutcome::Value(value),
            DecodeOutcome::Erased { by } => DecodeOutcome::Erased { by: *by },
        }
    }

    /// Maps the contained value through `f`, passing [`DecodeOutcome::Erased`]
    /// through unchanged.
    #[inline]
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> DecodeOutcome<U> {
        match self {
            DecodeOutcome::Value(value) => DecodeOutcome::Value(f(value)),
            DecodeOutcome::Erased { by } => DecodeOutcome::Erased { by },
        }
    }

    /// Maps the contained value through a fallible decoder `f`, passing
    /// [`DecodeOutcome::Erased`] through as `Ok(DecodeOutcome::Erased { by })`.
    #[inline]
    pub fn try_map<U, E>(self, f: impl FnOnce(T) -> Result<U, E>) -> Result<DecodeOutcome<U>, E> {
        match self {
            DecodeOutcome::Value(value) => Ok(DecodeOutcome::Value(f(value)?)),
            DecodeOutcome::Erased { by } => Ok(DecodeOutcome::Erased { by }),
        }
    }
}

/// A durable timer. Timers are set and cancelled while applying facts, so they
/// are rebuilt by replay and survive a restart.
///
/// Built outside this crate with [`Timer::new`], so that a field added later
/// is not a breaking change.
///
/// ```
/// use zero_rs_core::{Timer, Timestamp};
///
/// let timer = Timer::new(1, Timestamp(10), b"acct".to_vec(), Vec::new());
/// assert_eq!(timer.id, 1);
/// ```
///
/// ```compile_fail,E0639
/// use zero_rs_core::{Timer, Timestamp};
///
/// let _ = Timer {
///     id: 1,
///     due: Timestamp(10),
///     key: Vec::new(),
///     payload: Vec::new(),
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Timer {
    /// Chosen by the application. Setting a timer with an id that exists
    /// replaces it.
    pub id: u64,
    /// When it is due.
    pub due: Timestamp,
    /// The routing key the resulting command is decided under.
    pub key: Vec<u8>,
    /// Anything the application wants back when the timer fires.
    pub payload: Vec<u8>,
}

impl Timer {
    /// Builds a durable timer due at `due` under routing key `key`.
    pub fn new(id: u64, due: Timestamp, key: Vec<u8>, payload: Vec<u8>) -> Timer {
        Timer {
            id,
            due,
            key,
            payload,
        }
    }
}

/// Timer operations available while applying a fact.
pub trait TimerOps {
    /// Sets or replaces a timer.
    fn set(&mut self, timer: Timer);
    /// Cancels a timer. Returns whether it existed.
    fn cancel(&mut self, id: u64) -> bool;
}

/// One timer change declared ahead of `apply` through [`App::apply_timers`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerChange {
    /// Sets or replaces timer `id`, whose key and payload total `bytes`.
    Set {
        /// The timer identifier.
        id: u64,
        /// `key.len() + payload.len()`, saturating on overflow.
        bytes: usize,
    },
    /// Cancels timer `id`.
    Cancel(u64),
}

/// Timer changes collected across the facts of one record for pre-write limit
/// checks.
#[derive(Clone, Debug, Default)]
pub struct TimerPlan {
    changes: Vec<TimerChange>,
}

impl TimerPlan {
    /// An empty plan.
    pub fn new() -> TimerPlan {
        TimerPlan::default()
    }

    /// Removes every declared change while keeping the buffer's capacity.
    pub fn clear(&mut self) {
        self.changes.clear();
    }

    /// Whether no timer changes were declared.
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// The number of declared changes.
    pub fn len(&self) -> usize {
        self.changes.len()
    }

    /// The declared changes, in order.
    pub fn changes(&self) -> &[TimerChange] {
        &self.changes
    }

    /// Declares that applying the fact sets or replaces timer `id` with a key
    /// of `key_bytes` and a payload of `payload_bytes`.
    pub fn set(&mut self, id: u64, key_bytes: usize, payload_bytes: usize) {
        self.changes.push(TimerChange::Set {
            id,
            bytes: key_bytes.saturating_add(payload_bytes),
        });
    }

    /// Declares that applying the fact cancels timer `id`.
    pub fn cancel(&mut self, id: u64) {
        self.changes.push(TimerChange::Cancel(id));
    }
}

/// Reusable flat buffer that holds `(topic, body)` pairs written through
/// [`Publish`].
///
/// Keeping one buffer across calls avoids per-fact heap allocation once its
/// capacity is warm.
#[derive(Clone, Debug, Default)]
pub struct PublishBuf {
    data: Vec<u8>,
    spans: Vec<(usize, usize)>,
}

impl PublishBuf {
    /// An empty buffer with no heap allocation.
    pub fn new() -> PublishBuf {
        PublishBuf::default()
    }

    /// Removes every recorded pair while keeping the backing capacity.
    #[inline]
    pub fn clear(&mut self) {
        self.data.clear();
        self.spans.clear();
    }

    /// Whether no pairs are recorded.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// How many `(topic, body)` pairs are recorded.
    #[inline]
    pub fn len(&self) -> usize {
        self.spans.len()
    }

    /// Total topic and body bytes currently stored.
    #[inline]
    pub fn bytes_len(&self) -> usize {
        self.data.len()
    }

    /// Heap capacity, in bytes, currently held for topic and body data.
    #[inline]
    pub fn bytes_capacity(&self) -> usize {
        self.data.capacity()
    }

    /// Clears recorded pairs and shrinks the backing byte capacity to `cap`
    /// when it currently exceeds `cap`.
    pub fn shrink_bytes_to(&mut self, cap: usize) {
        self.clear();
        if self.data.capacity() > cap {
            self.data.shrink_to(cap);
        }
        let span_keep = if cap == 0 { 0 } else { 16 };
        if self.spans.capacity() > span_keep {
            self.spans.shrink_to(span_keep);
        }
    }

    /// Borrows `self` as a [`Publish`] collector with default bounds, appending
    /// to any pairs already stored.
    #[inline]
    pub fn writer(&mut self) -> Publish<'_> {
        Publish::new(self)
    }

    /// Iterates over the recorded `(topic, body)` pairs in emission order.
    #[inline]
    pub fn iter(&self) -> PublishIter<'_> {
        PublishIter {
            data: &self.data,
            spans: &self.spans,
            index: 0,
            start: 0,
        }
    }

    /// Returns the `(topic, body)` pair at `index`, if present.
    #[doc(hidden)]
    #[inline]
    pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
        let &(topic_end, body_end) = self.spans.get(index)?;
        let start = if index == 0 {
            0
        } else {
            self.spans.get(index - 1)?.1
        };
        Some((
            self.data.get(start..topic_end)?,
            self.data.get(topic_end..body_end)?,
        ))
    }
}

/// Iterator over the `(topic, body)` pairs stored in a [`PublishBuf`].
#[derive(Clone, Debug)]
pub struct PublishIter<'a> {
    data: &'a [u8],
    spans: &'a [(usize, usize)],
    index: usize,
    start: usize,
}

impl<'a> Iterator for PublishIter<'a> {
    type Item = (&'a [u8], &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let &(topic_end, body_end) = self.spans.get(self.index)?;
        let start = self.start;
        self.index += 1;
        self.start = body_end;
        let topic = self.data.get(start..topic_end)?;
        let body = self.data.get(topic_end..body_end)?;
        Some((topic, body))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.spans.len().saturating_sub(self.index);
        (rem, Some(rem))
    }
}

impl ExactSizeIterator for PublishIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.spans.len().saturating_sub(self.index)
    }
}

impl FusedIterator for PublishIter<'_> {}

struct TruncateGuard<'a> {
    data: &'a mut Vec<u8>,
    start: usize,
    commit: bool,
}

impl Drop for TruncateGuard<'_> {
    fn drop(&mut self) {
        if !self.commit {
            self.data.truncate(self.start);
        }
    }
}

/// Bounded byte writer passed to the closure of [`Publish::write`].
///
/// Writes past the enclosing [`Publish`] byte limit stop without allocating
/// beyond that limit, and the whole `(topic, body)` pair is discarded when the
/// closure returns.
#[derive(Debug)]
pub struct PublishWriter<'a> {
    data: &'a mut Vec<u8>,
    limit: usize,
    overflowed: bool,
}

impl PublishWriter<'_> {
    /// Bytes still available before the enclosing [`Publish`] byte limit is
    /// reached.
    #[inline]
    pub fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.data.len())
    }

    /// Whether an earlier write exceeded the byte limit and marked this entry
    /// to be discarded.
    #[inline]
    pub fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// Appends `bytes` to the body if it fits within the byte limit.
    #[inline]
    pub fn extend_from_slice(&mut self, bytes: &[u8]) -> bool {
        if self.overflowed {
            return false;
        }
        let Some(end) = self.data.len().checked_add(bytes.len()) else {
            self.overflowed = true;
            return false;
        };
        if end > self.limit {
            self.overflowed = true;
            return false;
        }
        self.data.extend_from_slice(bytes);
        true
    }

    /// Appends a single byte to the body if it fits within the byte limit.
    #[inline]
    pub fn push(&mut self, byte: u8) -> bool {
        self.extend_from_slice(&[byte])
    }

    /// Appends `count` copies of `byte` to the body if they fit within the byte
    /// limit.
    #[inline]
    pub fn fill(&mut self, byte: u8, count: usize) -> bool {
        if self.overflowed {
            return false;
        }
        let Some(end) = self.data.len().checked_add(count) else {
            self.overflowed = true;
            return false;
        };
        if end > self.limit {
            self.overflowed = true;
            return false;
        }
        self.data.resize(end, byte);
        true
    }
}

impl fmt::Write for PublishWriter<'_> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.extend_from_slice(s.as_bytes()) {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

impl io::Write for PublishWriter<'_> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.extend_from_slice(buf) {
            Ok(buf.len())
        } else {
            Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "publish byte limit exceeded",
            ))
        }
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Collector of `(topic, body)` pairs emitted by [`App::publish`] for one fact.
///
/// Backed by a caller-owned [`PublishBuf`] with upper bounds on both item count
/// and total bytes so one fact cannot cause unbounded memory growth. Pairs that
/// would exceed either bound are dropped without panicking and counted in
/// [`Publish::dropped`].
///
/// ```
/// use zero_rs_core::{Publish, PublishBuf};
///
/// let mut buf = PublishBuf::new();
/// let mut out = Publish::new(&mut buf);
/// assert!(out.push(b"acme/orders", b"created"));
/// assert!(out.push(b"acme/audit", b"order:1"));
/// assert_eq!(
///     buf.iter().collect::<Vec<_>>(),
///     vec![
///         (b"acme/orders".as_slice(), b"created".as_slice()),
///         (b"acme/audit".as_slice(), b"order:1".as_slice()),
///     ],
/// );
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub struct Publish<'a> {
    buf: &'a mut PublishBuf,
    max_items: usize,
    max_bytes: usize,
    dropped: usize,
}

impl<'a> Publish<'a> {
    /// Default limit on `(topic, body)` pairs stored per fact.
    pub const DEFAULT_MAX_ITEMS: usize = 256;

    /// Default limit on combined topic and body bytes stored per fact (64 MiB).
    pub const DEFAULT_MAX_BYTES: usize = 64 << 20;

    /// Creates a collector appending into `buf` using
    /// [`Publish::DEFAULT_MAX_ITEMS`] and [`Publish::DEFAULT_MAX_BYTES`].
    #[inline]
    pub fn new(buf: &'a mut PublishBuf) -> Publish<'a> {
        Publish::with_limits(buf, Self::DEFAULT_MAX_ITEMS, Self::DEFAULT_MAX_BYTES)
    }

    /// Creates a collector appending into `buf` capped at `max_items` total
    /// pairs and `max_bytes` total topic-and-body bytes in `buf`.
    #[inline]
    pub fn with_limits(buf: &'a mut PublishBuf, max_items: usize, max_bytes: usize) -> Publish<'a> {
        Publish {
            buf,
            max_items,
            max_bytes,
            dropped: 0,
        }
    }

    /// Records one `(topic, body)` pair. Returns `false` and increments
    /// [`Publish::dropped`] if adding the pair would exceed the item or byte
    /// limit.
    #[inline]
    pub fn push(&mut self, topic: &[u8], body: &[u8]) -> bool {
        if self.buf.spans.len() >= self.max_items {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        let Some(added) = topic.len().checked_add(body.len()) else {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        };
        let Some(body_end) = self.buf.data.len().checked_add(added) else {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        };
        if body_end > self.max_bytes {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        let topic_end = self.buf.data.len() + topic.len();
        self.buf.data.extend_from_slice(topic);
        self.buf.data.extend_from_slice(body);
        self.buf.spans.push((topic_end, body_end));
        true
    }

    /// Records one `(topic, body)` pair by encoding the body straight into the
    /// backing buffer through a bounded [`PublishWriter`].
    ///
    /// Returns `false`, leaves the buffer unchanged, and increments
    /// [`Publish::dropped`] if the item limit is already reached, `topic` does
    /// not fit within the byte limit, or any write inside `encode` overflows
    /// the byte limit.
    pub fn write(&mut self, topic: &[u8], encode: impl FnOnce(&mut PublishWriter<'_>)) -> bool {
        if self.buf.spans.len() >= self.max_items {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        let start = self.buf.data.len();
        let Some(topic_end) = start.checked_add(topic.len()) else {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        };
        if topic_end > self.max_bytes {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        let mut guard = TruncateGuard {
            data: &mut self.buf.data,
            start,
            commit: false,
        };
        guard.data.extend_from_slice(topic);
        let mut writer = PublishWriter {
            data: &mut *guard.data,
            limit: self.max_bytes,
            overflowed: false,
        };
        encode(&mut writer);
        if writer.overflowed {
            drop(guard);
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        let body_end = guard.data.len();
        guard.commit = true;
        drop(guard);
        self.buf.spans.push((topic_end, body_end));
        true
    }

    /// Whether no pairs are stored in the underlying buffer.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// How many `(topic, body)` pairs are stored in the underlying buffer.
    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Total topic and body bytes stored in the underlying buffer.
    #[inline]
    pub fn bytes_len(&self) -> usize {
        self.buf.bytes_len()
    }

    /// How many pairs this collector discarded for exceeding `max_items` or
    /// `max_bytes`.
    #[inline]
    pub fn dropped(&self) -> usize {
        self.dropped
    }

    /// Maximum number of pairs allowed in the underlying buffer.
    #[inline]
    pub fn max_items(&self) -> usize {
        self.max_items
    }

    /// Maximum combined topic and body bytes allowed in the underlying buffer.
    #[inline]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Iterates over the `(topic, body)` pairs stored in the underlying buffer.
    #[inline]
    pub fn iter(&self) -> PublishIter<'_> {
        self.buf.iter()
    }
}

/// Extension points that run on the partition core around `decide`.
///
/// The unit type implements it with no behaviour.
pub trait Hooks<A: App>: Send + 'static {
    /// Whether [`Hooks::after_commit`] is wanted. The engine keeps a
    /// record's facts until the record is durable only if this is `true`.
    const AFTER_COMMIT: bool = false;

    /// Runs before [`App::decide`] for every externally submitted command, with
    /// that run's context, and may give a command to decide in this run in
    /// place of `command`, or reject it. This is where work such as sealing
    /// fields belongs. Commands synthesized internally by [`App::on_timer`] go
    /// straight to [`App::decide`] without calling `before_decide` (per D45).
    ///
    /// `Ok(None)` decides the command as it is; `Ok(Some(c))` decides `c` in
    /// this run, while the command set aside stays as it arrived, so the next
    /// run starts from it again; `Err` rejects the command.
    ///
    /// A command whose data is not in memory runs more than once, and the
    /// hook with it. A read of `ctx.store` that misses makes the run a miss,
    /// whatever the hook returns, a rejection included. So what the hook
    /// keeps in `self` must not assume a run is final: a counter there counts
    /// runs, not commands, and work that must happen once for a command
    /// belongs in [`Hooks::after_commit`]. `Ok(Some(c))` builds `c` anew at
    /// every run, which allocates if it holds heap data; a hook that only
    /// passes or rejects allocates nothing.
    fn before_decide(
        &mut self,
        _command: &A::Command,
        _ctx: &DecideCtx<'_>,
    ) -> Result<Option<A::Command>, A::Rejection> {
        Ok(None)
    }

    /// Runs after a record is durable, with its facts, if
    /// [`Hooks::AFTER_COMMIT`] is `true`. Must not block.
    fn after_commit(&mut self, _lsn: Lsn, _key: &[u8], _facts: &[A::Fact]) {}
}

impl<A: App> Hooks<A> for () {}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::{
        Admit, App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Lsn, PartitionId,
        Position, Publish, PublishBuf, QueryCtx, ReadSet, Refusal, SnapshotCtx, SubscriptionEnd,
        Timer, TimerOps, Timestamp, no_tables,
    };
    use crate::error::RefusalCode;

    #[test]
    fn codec_and_snapshot_contexts_and_decode_outcome_helpers() {
        let pos = Position {
            partition: 4,
            lsn: Lsn(99),
        };
        let cctx = CodecCtx::new(4, b"tenant/scope/k", pos);
        assert_eq!(cctx.partition(), 4);
        assert_eq!(cctx.key(), b"tenant/scope/k");
        assert_eq!(cctx.position(), pos);
        assert_eq!(cctx.lsn(), Lsn(99));

        let sctx = SnapshotCtx::new(4, pos);
        assert_eq!(sctx.partition(), 4);
        assert_eq!(sctx.position(), pos);
        assert_eq!(sctx.lsn(), Lsn(99));

        let val: DecodeOutcome<u32> = DecodeOutcome::Value(7);
        assert!(val.is_value());
        assert!(!val.is_erased());
        assert_eq!(val.erased_by(), None);
        assert_eq!(val.as_ref(), DecodeOutcome::Value(&7));
        assert_eq!(val.map(|v| v * 3), DecodeOutcome::Value(21));
        assert_eq!(
            val.try_map(|v| Ok::<_, &str>(v + 1)),
            Ok(DecodeOutcome::Value(8))
        );
        assert_eq!(val.try_map(|_| Err::<u32, _>("bad")), Err("bad"));
        assert_eq!(val.into_value(), Some(7));

        let erased_at = Position {
            partition: 4,
            lsn: Lsn(120),
        };
        let erased: DecodeOutcome<u32> = DecodeOutcome::Erased { by: erased_at };
        assert!(!erased.is_value());
        assert!(erased.is_erased());
        assert_eq!(erased.erased_by(), Some(erased_at));
        assert_eq!(erased.as_ref(), DecodeOutcome::Erased { by: erased_at });
        assert_eq!(
            erased.map(|v| v * 3),
            DecodeOutcome::Erased { by: erased_at }
        );
        assert_eq!(
            erased.try_map(|_| Err::<u32, _>("never called")),
            Ok(DecodeOutcome::Erased { by: erased_at })
        );
        assert_eq!(erased.into_value(), None);
    }

    #[test]
    fn publish_push_and_write_preserve_order_and_reuse_capacity() {
        let mut buf = PublishBuf::new();
        {
            let mut out = Publish::new(&mut buf);
            assert!(out.is_empty());
            assert_eq!(out.max_items(), Publish::DEFAULT_MAX_ITEMS);
            assert_eq!(out.max_bytes(), Publish::DEFAULT_MAX_BYTES);
            assert!(out.push(b"acme/a", b"one"));
            assert!(out.write(b"acme/b", |w| {
                assert!(w.extend_from_slice(b"two-"));
                let n = 2;
                let _ = write!(w, "{n}");
                assert!(w.push(b'!'));
            }));
            assert!(out.write(b"acme/c", |w| {
                assert_eq!(std::io::Write::write(w, b"io").unwrap(), 2);
                assert!(w.fill(b'.', 3));
            }));
            assert_eq!(out.len(), 3);
            assert_eq!(out.dropped(), 0);
            assert_eq!(out.iter().len(), 3);
        }
        assert_eq!(
            buf.iter().collect::<Vec<_>>(),
            vec![
                (b"acme/a".as_slice(), b"one".as_slice()),
                (b"acme/b".as_slice(), b"two-2!".as_slice()),
                (b"acme/c".as_slice(), b"io...".as_slice()),
            ]
        );
        let cap = buf.bytes_capacity();
        assert!(cap >= buf.bytes_len());
        buf.clear();
        assert!(buf.is_empty());
        assert_eq!(buf.bytes_len(), 0);
        assert_eq!(buf.bytes_capacity(), cap);

        assert!(buf.writer().push(b"acme/d", b"ok"));
        assert_eq!(
            buf.iter().collect::<Vec<_>>(),
            vec![(b"acme/d".as_slice(), b"ok".as_slice())]
        );
        buf.shrink_bytes_to(0);
        assert!(buf.is_empty());
        assert_eq!(buf.bytes_capacity(), 0);
    }

    #[test]
    fn publish_enforces_item_and_byte_limits_and_rolls_back_partial_writes() {
        let mut buf = PublishBuf::new();
        let mut out = Publish::with_limits(&mut buf, 2, 10);
        assert!(out.push(b"t1", b"abc")); // 5 bytes
        // Byte limit exceeded by push: leaves buffer unchanged.
        assert!(!out.push(b"t2", b"1234")); // +6 = 11 > 10
        assert_eq!(out.dropped(), 1);
        assert_eq!(out.len(), 1);
        assert_eq!(out.bytes_len(), 5);

        // Byte limit exceeded inside write closure: rolls back topic and partial body.
        assert!(!out.write(b"t2", |w| {
            assert_eq!(w.remaining(), 3);
            assert!(w.extend_from_slice(b"12"));
            assert!(!w.extend_from_slice(b"34"));
            assert!(w.overflowed());
            assert!(std::io::Write::write(w, b"x").is_err());
            assert!(write!(w, "y").is_err());
        }));
        assert_eq!(out.dropped(), 2);
        assert_eq!(out.len(), 1);
        assert_eq!(out.bytes_len(), 5);

        // Exact fit succeeds.
        assert!(out.write(b"t2", |w| {
            assert!(w.fill(b'z', 3));
        }));
        assert_eq!(out.len(), 2);
        assert_eq!(out.bytes_len(), 10);

        // Item limit exceeded even for empty topic and body.
        assert!(!out.push(b"", b""));
        assert!(!out.write(b"", |_| {}));
        assert_eq!(out.dropped(), 4);
        assert_eq!(
            buf.iter().collect::<Vec<_>>(),
            vec![
                (b"t1".as_slice(), b"abc".as_slice()),
                (b"t2".as_slice(), b"zzz".as_slice()),
            ]
        );
    }

    #[test]
    fn publish_write_panic_rolls_back_uncommitted_bytes() {
        let mut buf = PublishBuf::new();
        assert!(Publish::new(&mut buf).push(b"keep", b"val"));
        let before_len = buf.bytes_len();

        let res = catch_unwind(AssertUnwindSafe(|| {
            let mut out = Publish::new(&mut buf);
            out.write(b"temp", |w| {
                w.extend_from_slice(b"partial");
                panic!("boom");
            });
        }));
        assert!(res.is_err());
        assert_eq!(buf.bytes_len(), before_len);
        assert!(Publish::new(&mut buf).push(b"after", b"ok"));
        assert_eq!(
            buf.iter().collect::<Vec<_>>(),
            vec![
                (b"keep".as_slice(), b"val".as_slice()),
                (b"after".as_slice(), b"ok".as_slice()),
            ]
        );
    }

    struct NoTimers;

    impl TimerOps for NoTimers {
        fn set(&mut self, _timer: Timer) {}
        fn cancel(&mut self, _id: u64) -> bool {
            false
        }
    }

    struct MinimalApp;

    impl App for MinimalApp {
        type Command = ();
        type Query = ();
        type Fact = ();
        type Reply = ();
        type Answer = ();
        type Rejection = ();
        type State = ();

        fn init(&self, _partition: PartitionId) -> Self::State {}
        fn decide(
            &self,
            _state: &Self::State,
            _command: &Self::Command,
            _ctx: &DecideCtx<'_>,
            _facts: &mut Vec<Self::Fact>,
        ) -> Result<Self::Reply, Self::Rejection> {
            Ok(())
        }
        fn apply(&self, _state: &mut Self::State, _fact: &Self::Fact, _ctx: &mut ApplyCtx<'_>) {}
        fn query(
            &self,
            _state: &Self::State,
            _query: &Self::Query,
            _ctx: &QueryCtx<'_>,
        ) -> Self::Answer {
        }
        fn encode_fact(&self, _fact: &Self::Fact, _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}
        fn decode_fact(
            &self,
            _bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
            Ok(DecodeOutcome::Value(()))
        }
        fn encode_reply(&self, _reply: &Self::Reply, _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}
        fn decode_reply(
            &self,
            _bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
            Ok(DecodeOutcome::Value(()))
        }
    }

    #[test]
    fn default_routing_and_admit_hooks_and_admit_variants() {
        let app = MinimalApp;
        assert_eq!(app.route_key(b"scope"), None);
        assert_eq!(
            app.admit(&(), b"scope", b"alice", Some(Lsn(3)), no_tables()),
            Admit::Yes
        );
        let mut reads = ReadSet::new();
        app.prefetch_admit(b"scope", b"alice", &mut reads);
        assert!(reads.is_empty());

        assert_eq!(Admit::From(Lsn(7)), Admit::From(Lsn(7)));
        let moved = Refusal::moved(Some(2), "moved");
        assert_eq!(Admit::Refuse(moved.clone()), Admit::Refuse(moved));
    }

    #[test]
    fn apply_ctx_subscription_ends_primary_only_and_zero_alloc_when_ignored() {
        let mut timers = NoTimers;
        let moved = Refusal::moved(Some(3), "scope moved");
        let kicked = Refusal::new(RefusalCode::Forbidden, "removed");

        // No sink attached: safe no-op.
        let mut no_sink = ApplyCtx::new(Lsn(1), Timestamp(10), b"k", false, &mut timers);
        no_sink.end_subscriptions(b"k", moved.clone());
        no_sink.end_subscriptions_for(b"k", b"alice", kicked.clone());

        // Replay ignores the sink and never allocates into `ends`.
        let mut replay_ends = Vec::new();
        let mut replay_ctx = ApplyCtx::new(Lsn(2), Timestamp(20), b"k", true, &mut timers)
            .with_subscription_ends(&mut replay_ends);
        replay_ctx.end_subscriptions(b"k", moved.clone());
        replay_ctx.end_subscriptions_for(b"k", b"alice", kicked.clone());
        assert!(replay_ends.is_empty());
        assert_eq!(replay_ends.capacity(), 0);

        // Primary live apply records all and caller-scoped ends distinctly.
        let mut live_ends = Vec::new();
        let mut live_ctx = ApplyCtx::new(Lsn(3), Timestamp(30), b"k", false, &mut timers)
            .with_subscription_ends(&mut live_ends);
        live_ctx.end_subscriptions(b"p1", moved.clone());
        live_ctx.end_subscriptions_for(b"p1", b"", kicked.clone());
        live_ctx.end_subscriptions_for(b"p2", b"alice", kicked.clone());
        // Flipping `replay` after attaching the sink also suppresses writes.
        live_ctx.replay = true;
        live_ctx.end_subscriptions(b"p3", moved.clone());

        assert_eq!(
            live_ends,
            vec![
                SubscriptionEnd::all(b"p1".to_vec(), moved),
                SubscriptionEnd::for_caller(b"p1".to_vec(), b"".to_vec(), kicked.clone()),
                SubscriptionEnd::for_caller(b"p2".to_vec(), b"alice".to_vec(), kicked),
            ]
        );
    }
}
