//! The application: commands in, facts out.

use std::fmt;

use crate::error::CodecError;
use crate::ids::{Lsn, PartitionId, Timestamp};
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
/// * `apply` is also how state is rebuilt after a restart, so it must depend
///   only on the state, the fact and the context it is given, and on the
///   records the fact names ahead ([`App::apply_reads`]).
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
    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>);

    /// Answers a query from the state.
    ///
    /// The state holds every fact decided so far, whether or not its record
    /// has reached the disk yet. The engine holds the answer back until all
    /// of them are durable, so a caller never sees an answer built on
    /// something that could still be lost.
    fn query(&self, state: &Self::State, query: &Self::Query, ctx: &QueryCtx<'_>) -> Self::Answer;

    /// Says what the subscribers of a key are sent when a fact is recorded
    /// for that key: write the item to `out` and return `true`, or return
    /// `false` to send nothing for this fact, which is the default.
    ///
    /// Called only when the key has subscribers, once for each fact of a
    /// record, in the order the record holds them. The item is sent once the
    /// fact is durable (under relaxed durability, at once) and is numbered by
    /// the fact's index in the record, whatever `publish` returns for the
    /// other facts. It is called again on the same fact, decoded from the log,
    /// whenever a subscriber catches up, on whichever replica serves it, after
    /// a restart and under a later version of the application. So it must
    /// depend on the fact alone and give the same item each time for one
    /// version of the application.
    fn publish(&self, _fact: &Self::Fact, _out: &mut Vec<u8>) -> bool {
        false
    }

    /// Turns a due timer into a command. Returning `None` drops the timer.
    fn on_timer(&self, _state: &Self::State, _timer: &Timer) -> Option<Self::Command> {
        None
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

    /// Encodes a fact for the log.
    fn encode_fact(&self, fact: &Self::Fact, out: &mut Vec<u8>);
    /// Decodes a fact read from the log.
    fn decode_fact(&self, bytes: &[u8]) -> Result<Self::Fact, CodecError>;
    /// Encodes a reply for the log, which keeps it so that a repeated command
    /// gets the same reply. Server mode sends clients what
    /// [`App::encode_client_reply`] writes, which by default is the same.
    fn encode_reply(&self, reply: &Self::Reply, out: &mut Vec<u8>);
    /// Decodes a stored reply for a repeated command.
    fn decode_reply(&self, bytes: &[u8]) -> Result<Self::Reply, CodecError>;

    /// Writes a snapshot of [`App::State`] to `out` and returns `true`, or
    /// returns `false` if this application does not support snapshots.
    /// Without snapshots a restart replays the whole log.
    ///
    /// It covers `State` only: the tables are the kernel's to keep. An
    /// application that declares tables must return `true`, if only with
    /// an empty snapshot, and a start is refused otherwise, because without
    /// it no checkpoint could be taken and the log could never be released.
    fn snapshot(&self, _state: &Self::State, _out: &mut Vec<u8>) -> bool {
        false
    }
    /// Rebuilds [`App::State`] from a snapshot written by [`App::snapshot`].
    fn restore(&self, _partition: PartitionId, _bytes: &[u8]) -> Result<Self::State, CodecError> {
        Err(CodecError::unsupported())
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
    /// are still enforced against the engine's timer limits when applied.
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
        self.encode_reply(reply, out)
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
    /// True while the log is being replayed after a restart.
    pub replay: bool,
    /// The partition's durable timers.
    pub timers: &'a mut dyn TimerOps,
    /// The partition's tables, to write. It reads only what the fact named
    /// ahead ([`App::apply_reads`]). An application that declares no table
    /// has a store with none.
    pub store: &'a mut dyn StateWrite,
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
        }
    }

    /// The same context, writing the tables through `store`.
    pub fn with_store(mut self, store: &'a mut dyn StateWrite) -> ApplyCtx<'a> {
        self.store = store;
        self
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

/// Extension points that run on the partition core around `decide`.
///
/// The unit type implements it with no behaviour.
pub trait Hooks<A: App>: Send + 'static {
    /// Whether [`Hooks::after_commit`] is wanted. The engine keeps a
    /// record's facts until the record is durable only if this is `true`.
    const AFTER_COMMIT: bool = false;

    /// Runs before every run of `decide`, with that run's context, and may
    /// give a command to decide in this run in place of `command`, or reject
    /// it. This is where work such as sealing fields belongs.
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
