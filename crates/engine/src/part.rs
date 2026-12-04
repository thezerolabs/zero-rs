//! What a partition is made of: its state and what the engine keeps beside
//! it. The engine holds one of these, and so does a follower that rebuilds
//! the same state from the log to take snapshots.

use std::collections::HashMap;
use std::sync::Arc;

use zr_base::crc32c;
use zr_core::record::{RecordView, get_var, put_var};
use zr_core::{
    App, ApplyCtx, CodecError, IdemKey, Lsn, PartitionId, StateWrite, Timer, TimerOps, Timestamp,
};

use crate::error::EngineError;
use crate::idem::{IdemTable, Place};
use crate::timers::Timers;

/// The snapshot's first bytes, which end with its version. Version 2 holds
/// the routing key of each remembered command, where version 1 held its
/// hash. Version 3 holds besides, after each command's idempotency key, one
/// byte that says whether it answers any caller ([`LEGACY`]) or the callers
/// of one scope ([`SCOPED`]), and then that scope after its length. A
/// partition that remembers no command for a scope is written in version 2,
/// byte for byte as before scopes, and both versions are read.
const MAGIC: &[u8; 8] = b"ZRSNAP\0\x03";

/// The first bytes of a snapshot of version 2.
const MAGIC_V2: &[u8; 8] = b"ZRSNAP\0\x02";

/// What a snapshot of version 3 holds for a command that answers any
/// caller, remembered from a record written before scopes.
const LEGACY: u8 = 0;

/// What a snapshot of version 3 holds for a command that answers the
/// callers of one scope.
const SCOPED: u8 = 1;

/// The last position there is, which no record takes, so that the position
/// after every record is one there is (D475, D478).
const LAST: Lsn = Lsn(u64::MAX);

/// One partition's state, together with the idempotency table and the
/// timers, and the position up to which records have been applied.
///
/// There is one way a record changes a partition, and both the engine and
/// replay go through it, so a state rebuilt from the log is the state the
/// engine had.
pub struct Core<A: App> {
    pub(crate) app: Arc<A>,
    pub(crate) partition: PartitionId,
    pub(crate) state: A::State,
    pub(crate) idem: IdemTable,
    pub(crate) timers: Timers,
    /// The stamp of the `set` that made each timer.
    pub(crate) stamps: Stamps,
    pub(crate) applied: Lsn,
    /// The time on the last record applied.
    pub(crate) at: Timestamp,
    idem_entries: usize,
    idem_bytes: usize,
    scratch: Vec<A::Fact>,
    /// Set while the application applies a record's facts, and cleared once
    /// it has applied them all. A panic of the application in between
    /// leaves it set, with a state that holds half of the record (DX11210).
    poisoned: bool,
}

impl<A: App> Core<A> {
    /// An empty partition. The idempotency table remembers up to
    /// `idem_entries` commands and `idem_bytes` bytes of replies.
    pub fn new(
        app: Arc<A>,
        partition: PartitionId,
        idem_entries: usize,
        idem_bytes: usize,
    ) -> Core<A> {
        let state = app.init(partition);
        let stamps = Stamps::new(!app.tables().is_empty());
        Core {
            app,
            partition,
            state,
            idem: IdemTable::new(idem_entries, idem_bytes),
            timers: Timers::default(),
            stamps,
            applied: Lsn::ZERO,
            at: Timestamp(0),
            idem_entries,
            idem_bytes,
            scratch: Vec::new(),
            poisoned: false,
        }
    }

    /// An empty partition like this one: the same application, the same
    /// partition and the same bounds.
    pub(crate) fn emptied(&self) -> Core<A> {
        Core::new(
            self.app.clone(),
            self.partition,
            self.idem_entries,
            self.idem_bytes,
        )
    }

    /// A partition like this one, rebuilt from a snapshot taken at `lsn`.
    pub(crate) fn restored(&self, lsn: Lsn, bytes: &[u8]) -> Result<Core<A>, EngineError> {
        Core::restore(
            self.app.clone(),
            self.partition,
            self.idem_entries,
            self.idem_bytes,
            lsn,
            bytes,
        )
    }

    /// Whether the application panicked while it applied a record to this
    /// partition. Its state may then hold half of that record, while
    /// [`Core::applied`] still says the record before it. Such a partition
    /// is not applied to again ([`Core::apply_record`]), and neither saved
    /// ([`Core::snapshot`]) nor copied ([`Core::duplicate`]): whoever holds
    /// it drops it and starts from a snapshot taken before (DX11210).
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Not built yet.
    #[doc(hidden)]
    pub fn publish_tables(&self) -> Option<Arc<dyn zr_core::StateVersion>> {
        None
    }

    /// Not built yet.
    #[doc(hidden)]
    pub fn tables_version(&self) -> Option<Arc<dyn zr_core::StateVersion>> {
        None
    }

    /// Not built yet.
    #[doc(hidden)]
    pub fn tables_wanted(&self) -> bool {
        false
    }

    /// The application.
    pub fn app(&self) -> &Arc<A> {
        &self.app
    }

    /// The partition this is.
    pub fn partition(&self) -> PartitionId {
        self.partition
    }

    /// The position of the last record applied.
    pub fn applied(&self) -> Lsn {
        self.applied
    }

    /// The application's state.
    pub fn state(&self) -> &A::State {
        &self.state
    }

    /// The number of commands remembered for idempotency.
    pub fn remembered(&self) -> usize {
        self.idem.len()
    }

    /// The number of timers set.
    pub fn timers(&self) -> usize {
        self.timers.len()
    }

    /// The one place a record changes the partition. A command with an
    /// idempotency key is remembered where the table files it, for the scope
    /// it comes with, or, with none, for any caller, as one read from a
    /// record written before scopes is.
    ///
    /// `store` is where `apply` writes the tables: the engine's table on the
    /// primary, the store on a standby, none for an application without
    /// tables.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit(
        &mut self,
        lsn: Lsn,
        at: Timestamp,
        key: &[u8],
        idem: Option<(Place, Option<&[u8]>)>,
        timer: Option<u64>,
        reply: &[u8],
        facts: &[A::Fact],
        replay: bool,
        mut store: Option<&mut dyn StateWrite>,
    ) {
        debug_assert_eq!(lsn, self.applied.next());
        // Cleared below, once every fact is applied. If the application
        // panics in between, the mark stays (DX11210).
        self.poisoned = true;
        if let Some(id) = timer {
            // The timer fired. Its facts may set it again.
            self.timers.remove(id);
            self.stamps.remove(id);
        }
        for fact in facts {
            let mut timers = Stamped {
                timers: &mut self.timers,
                stamps: &mut self.stamps,
            };
            let mut ctx = ApplyCtx::new(lsn, at, key, replay, &mut timers);
            if let Some(store) = store.as_deref_mut() {
                ctx = ctx.with_store(store);
            }
            self.app.apply(&mut self.state, fact, &mut ctx);
        }
        if let Some((place, scope)) = idem {
            self.idem.insert_at(place, key, scope, lsn, reply);
        }
        self.applied = lsn;
        if at > self.at {
            self.at = at;
        }
        self.poisoned = false;
    }

    /// Applies one record read from the log. The record must be the one
    /// after the last applied. No record takes the last position there is,
    /// 2^64 - 1, so one said to be there is refused (D478). On an error
    /// nothing has changed.
    ///
    /// If the application panics while it applies the record, the partition
    /// is poisoned ([`Core::is_poisoned`]), and every later call returns
    /// [`EngineError::Poisoned`].
    pub fn apply_record(&mut self, lsn: Lsn, payload: &[u8]) -> Result<(), EngineError> {
        self.apply_record_in(lsn, payload, None)
    }

    /// Applies one record read from the log as [`Core::apply_record`] does,
    /// writing the partition's tables into `store`: what a standby does with
    /// the store it keeps.
    ///
    /// **Not stable**: the standby's path, for the runtime and the
    /// simulator.
    #[doc(hidden)]
    pub fn apply_record_to(
        &mut self,
        lsn: Lsn,
        payload: &[u8],
        store: &mut dyn StateWrite,
    ) -> Result<(), EngineError> {
        self.apply_record_in(lsn, payload, Some(store))
    }

    fn apply_record_in(
        &mut self,
        lsn: Lsn,
        payload: &[u8],
        store: Option<&mut dyn StateWrite>,
    ) -> Result<(), EngineError> {
        if self.poisoned {
            return Err(EngineError::Poisoned);
        }
        if lsn == LAST {
            return Err(EngineError::Record {
                lsn,
                error: CodecError::new("no record takes the last position there is"),
            });
        }
        if lsn != self.applied.next() {
            return Err(EngineError::Gap {
                expected: self.applied.next(),
                found: lsn,
            });
        }
        let view =
            RecordView::parse(payload).map_err(|error| EngineError::Record { lsn, error })?;
        let mut facts = std::mem::take(&mut self.scratch);
        facts.clear();
        for bytes in view.facts() {
            match self.app.decode_fact(bytes) {
                Ok(fact) => facts.push(fact),
                Err(error) => {
                    facts.clear();
                    self.scratch = facts;
                    return Err(EngineError::Record { lsn, error });
                }
            }
        }
        // A record of version 1 holds no scope, and what it remembers
        // answers any caller. One of version 2 is remembered for its scope,
        // whatever the engine's setting: replay follows the record.
        let idem = view
            .idem
            .map(|k| (self.idem.place(k, view.key, view.scope), view.scope));
        self.commit(
            lsn, view.at, view.key, idem, view.timer, view.reply, &facts, true, store,
        );
        facts.clear();
        self.scratch = facts;
        Ok(())
    }

    /// Writes a snapshot of the partition as of [`Core::applied`] into
    /// `out`, replacing what was there. Returns false, leaving `out` empty,
    /// if the application does not support snapshots, or if the partition
    /// is poisoned ([`Core::is_poisoned`]): there is no position its state
    /// is the state of.
    ///
    /// The snapshot holds the application's own snapshot, the idempotency
    /// table and the timers, and ends with a checksum. The same partition
    /// always gives the same bytes, provided the application's snapshot does.
    pub fn snapshot(&self, out: &mut Vec<u8>) -> bool {
        out.clear();
        if self.poisoned {
            return false;
        }
        let scoped = self.idem.scoped() > 0;
        out.extend_from_slice(if scoped { MAGIC } else { MAGIC_V2 });
        out.extend_from_slice(&self.partition.to_le_bytes());
        out.extend_from_slice(&self.applied.0.to_le_bytes());
        out.extend_from_slice(&self.at.0.to_le_bytes());
        let len_at = out.len();
        out.extend_from_slice(&[0u8; 8]);
        if !self.app.snapshot(&self.state, out) {
            out.clear();
            return false;
        }
        let len = (out.len() - len_at - 8) as u64;
        out[len_at..len_at + 8].copy_from_slice(&len.to_le_bytes());

        put_var(out, self.idem.len() as u64);
        for (key, entry) in self.idem.entries() {
            out.extend_from_slice(&key.0.to_le_bytes());
            if scoped {
                match entry.scope() {
                    None => out.push(LEGACY),
                    Some(scope) => {
                        out.push(SCOPED);
                        put_var(out, scope.len() as u64);
                        out.extend_from_slice(scope);
                    }
                }
            }
            let routing = entry.routing();
            put_var(out, routing.len() as u64);
            out.extend_from_slice(routing);
            out.extend_from_slice(&entry.lsn.0.to_le_bytes());
            put_var(out, entry.reply.len() as u64);
            out.extend_from_slice(&entry.reply);
        }
        put_var(out, self.timers.len() as u64);
        for timer in self.timers.in_order() {
            out.extend_from_slice(&timer.id.to_le_bytes());
            out.extend_from_slice(&timer.due.0.to_le_bytes());
            put_var(out, timer.key.len() as u64);
            out.extend_from_slice(&timer.key);
            put_var(out, timer.payload.len() as u64);
            out.extend_from_slice(&timer.payload);
        }
        let crc = crc32c(out);
        out.extend_from_slice(&crc.to_le_bytes());
        true
    }

    /// Rebuilds a partition from a snapshot taken at `lsn`.
    ///
    /// No record takes the last position there is, 2^64 - 1, so no snapshot
    /// is taken there: one that says it was is refused (D478).
    pub fn restore(
        app: Arc<A>,
        partition: PartitionId,
        idem_entries: usize,
        idem_bytes: usize,
        lsn: Lsn,
        bytes: &[u8],
    ) -> Result<Core<A>, EngineError> {
        let bad = |why: &str| EngineError::Snapshot(why.to_string());
        if bytes.len() < MAGIC.len() + 4 + 8 + 8 + 8 + 4 {
            return Err(bad("too short"));
        }
        let (body, crc) = bytes.split_at(bytes.len() - 4);
        if crc32c(body).to_le_bytes() != crc {
            return Err(bad("checksum does not match"));
        }
        let mut cur = Cur(body);
        let scoped = match cur.take(MAGIC.len()) {
            Some(magic) if magic == MAGIC => true,
            Some(magic) if magic == MAGIC_V2 => false,
            _ => return Err(bad("not a snapshot of this version")),
        };
        if cur.u32() != Some(partition) {
            return Err(bad("taken of another partition"));
        }
        if cur.u64() != Some(lsn.0) {
            return Err(bad("not taken at the position it is stored under"));
        }
        if lsn == LAST {
            return Err(bad(
                "taken at the last position there is, which no record takes",
            ));
        }
        let truncated = || bad("ends early");
        let at = cur.u64().ok_or_else(truncated)?;
        let app_len = cur.u64().ok_or_else(truncated)?;
        let app_bytes = usize::try_from(app_len)
            .ok()
            .and_then(|n| cur.take(n))
            .ok_or_else(truncated)?;
        let state = app.restore(partition, app_bytes).map_err(|e| {
            EngineError::Snapshot(format!("the application could not read it: {e}"))
        })?;

        let mut idem = IdemTable::new(idem_entries, idem_bytes);
        for _ in 0..cur.var().ok_or_else(truncated)? {
            let key = cur.u128().ok_or_else(truncated)?;
            // Version 2 knew no scopes: what it remembers answers any caller.
            let scope = if scoped {
                match cur.take(1).ok_or_else(truncated)? {
                    [LEGACY] => None,
                    [SCOPED] => Some(cur.bytes().ok_or_else(truncated)?),
                    _ => return Err(bad("remembers a command of an unknown kind")),
                }
            } else {
                None
            };
            let routing = cur.bytes().ok_or_else(truncated)?;
            let recorded = cur.u64().ok_or_else(truncated)?;
            let reply = cur.bytes().ok_or_else(truncated)?;
            idem.insert(IdemKey(key), routing, scope, Lsn(recorded), reply);
        }
        let mut timers = Timers::default();
        for _ in 0..cur.var().ok_or_else(truncated)? {
            let id = cur.u64().ok_or_else(truncated)?;
            let due = cur.u64().ok_or_else(truncated)?;
            let key = cur.bytes().ok_or_else(truncated)?.to_vec();
            let payload = cur.bytes().ok_or_else(truncated)?.to_vec();
            timers.set(Timer {
                id,
                due: Timestamp(due),
                key,
                payload,
            });
        }
        if !cur.0.is_empty() {
            return Err(bad("has bytes left over"));
        }
        // A timer restored gets a new stamp: no command made before is still
        // waiting for it.
        let mut stamps = Stamps::new(!app.tables().is_empty());
        for timer in timers.in_order() {
            stamps.set(timer.id);
        }
        Ok(Core {
            app,
            partition,
            state,
            idem,
            timers,
            stamps,
            applied: lsn,
            at: Timestamp(at),
            idem_entries,
            idem_bytes,
            scratch: Vec::new(),
            poisoned: false,
        })
    }

    /// A second copy of the partition, made by taking a snapshot and
    /// restoring it. `None` if the application does not support snapshots.
    /// A poisoned partition ([`Core::is_poisoned`]) is not copied.
    pub fn duplicate(&self) -> Result<Option<Core<A>>, EngineError> {
        if self.poisoned {
            return Err(EngineError::Poisoned);
        }
        let mut bytes = Vec::new();
        if !self.snapshot(&mut bytes) {
            return Ok(None);
        }
        Core::restore(
            self.app.clone(),
            self.partition,
            self.idem_entries,
            self.idem_bytes,
            self.applied,
            &bytes,
        )
        .map(Some)
    }
}

/// A stamp for each timer set, from a counter of its own: what a timer's
/// command set aside for data carries, so that it is dropped if its timer
/// was cancelled or set again meanwhile. Never written to a record or a
/// snapshot, and kept only for an application with tables, the only one
/// whose timers' commands are set aside.
pub(crate) struct Stamps {
    on: bool,
    by_id: HashMap<u64, u64>,
    next: u64,
}

impl Stamps {
    fn new(on: bool) -> Stamps {
        Stamps {
            on,
            by_id: HashMap::new(),
            next: 0,
        }
    }

    fn set(&mut self, id: u64) {
        if self.on {
            self.next += 1;
            self.by_id.insert(id, self.next);
        }
    }

    fn remove(&mut self, id: u64) {
        if self.on {
            self.by_id.remove(&id);
        }
    }

    /// The stamp of the timer set under `id`, if one is.
    pub(crate) fn get(&self, id: u64) -> Option<u64> {
        self.by_id.get(&id).copied()
    }
}

/// The timers as `apply` sees them, stamping each `set`.
struct Stamped<'a> {
    timers: &'a mut Timers,
    stamps: &'a mut Stamps,
}

impl TimerOps for Stamped<'_> {
    fn set(&mut self, timer: Timer) {
        self.stamps.set(timer.id);
        self.timers.set(timer);
    }

    fn cancel(&mut self, id: u64) -> bool {
        self.stamps.remove(id);
        self.timers.cancel(id)
    }
}

/// A reader over bytes that never runs off the end.
struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn u128(&mut self) -> Option<u128> {
        Some(u128::from_le_bytes(self.take(16)?.try_into().ok()?))
    }

    fn var(&mut self) -> Option<u64> {
        let (v, used) = get_var(self.0)?;
        self.0 = &self.0[used..];
        Some(v)
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.var()?).ok()?;
        self.take(len)
    }
}
