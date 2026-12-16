//! The table of commands a partition remembers having decided.

use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;
use std::sync::Arc;

use zr_base::NamespaceId;
use zr_core::record::put_var;
use zr_core::{IdemKey, KeyRange, Lsn, StateStore, StoreError, Timestamp, hash64};

use crate::idem_ttl::{
    EngineTtlIdem, TtlIdemConfig, TtlIdemStats, derive_idem_key_32, timestamp_to_ms,
};
use crate::timers::WalBackedStateStore;

/// Factory creating a fresh `(Box<dyn StateStore>, TtlIdemConfig)` when a
/// partition [`Core`](crate::Core) is duplicated, emptied, or restored.
pub type IdemStoreFactory =
    Arc<dyn Fn() -> Result<(Box<dyn StateStore>, TtlIdemConfig), StoreError> + Send + Sync>;

const DISK_IDEM_STAGE_MAX: usize = 2_048;

struct StagedIdem {
    key_32: [u8; 32],
    lsn: Lsn,
    at: Timestamp,
    expires_at_ms: u64,
    reply: Box<[u8]>,
}

struct DiskTtlIdem {
    inner: EngineTtlIdem<WalBackedStateStore>,
    staged: Vec<StagedIdem>,
    staged_index: HashMap<[u8; 32], usize>,
    scoped_count: usize,
    legacy_count: usize,
    min_lsn: Option<Lsn>,
    flushes: u64,
    factory: Option<IdemStoreFactory>,
}

impl DiskTtlIdem {
    fn new(
        store: Box<dyn StateStore>,
        config: TtlIdemConfig,
        factory: Option<IdemStoreFactory>,
    ) -> Self {
        let inner = EngineTtlIdem::new(WalBackedStateStore(store), config);
        let recovered = inner.ram_len() + (inner.spilled_count() as usize);
        Self {
            inner,
            staged: Vec::new(),
            staged_index: HashMap::new(),
            scoped_count: recovered,
            legacy_count: recovered,
            min_lsn: (recovered > 0).then_some(Lsn(1)),
            flushes: 0,
            factory,
        }
    }

    fn len(&self) -> usize {
        self.staged
            .len()
            .saturating_add(self.inner.ram_len())
            .saturating_add(self.inner.spilled_count() as usize)
    }

    fn flush_staged(&mut self) {
        if self.staged.is_empty() {
            return;
        }
        let last_at = self.staged.last().map_or(Timestamp(0), |s| s.at);
        let _ = self.inner.remember_key32_batch(
            last_at,
            self.staged
                .iter()
                .map(|s| (NamespaceId::DEFAULT, s.key_32, s.lsn, &s.reply[..])),
        );
        self.staged.clear();
        self.staged_index.clear();
        self.flushes = self.flushes.saturating_add(1);
        if self.flushes.is_multiple_of(16) {
            let _ = self.inner.expire_batch(last_at, 256);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn insert(
        &mut self,
        key: IdemKey,
        routing: &[u8],
        scope: Option<&[u8]>,
        lsn: Lsn,
        reply: &[u8],
        at: Timestamp,
        max_bytes: usize,
    ) {
        if self.inner.config().ttl_ms == 0 {
            return;
        }
        if routing.len() + scope.map_or(0, <[u8]>::len) + reply.len() > max_bytes {
            return;
        }
        if scope.is_some() {
            self.scoped_count = self.scoped_count.saturating_add(1);
        } else {
            self.legacy_count = self.legacy_count.saturating_add(1);
        }
        self.min_lsn = Some(self.min_lsn.map_or(lsn, |m| m.min(lsn)));
        let key_32 = derive_idem_key_32(key, routing, scope);
        let now_ms = timestamp_to_ms(at);
        let expires_at_ms = now_ms.saturating_add(self.inner.config().ttl_ms);
        if let Some(&idx) = self.staged_index.get(&key_32) {
            self.staged[idx] = StagedIdem {
                key_32,
                lsn,
                at,
                expires_at_ms,
                reply: reply.into(),
            };
            return;
        }
        let idx = self.staged.len();
        self.staged.push(StagedIdem {
            key_32,
            lsn,
            at,
            expires_at_ms,
            reply: reply.into(),
        });
        self.staged_index.insert(key_32, idx);
        if self.staged.len() >= DISK_IDEM_STAGE_MAX {
            self.flush_staged();
        }
    }

    fn probe_key32(
        &mut self,
        key_32: [u8; 32],
        now: Timestamp,
        now_ms: u64,
    ) -> Option<(Lsn, Box<[u8]>)> {
        if let Some(&idx) = self.staged_index.get(&key_32) {
            let entry = &self.staged[idx];
            if now_ms < entry.expires_at_ms {
                return Some((entry.lsn, entry.reply.clone()));
            }
            self.flush_staged();
            return None;
        }
        self.inner
            .lookup_key32(NamespaceId::DEFAULT, key_32, now)
            .ok()
            .flatten()
            .map(|hit| (hit.lsn, hit.reply.into_boxed_slice()))
    }

    fn lookup(
        &mut self,
        key: IdemKey,
        routing: &[u8],
        caller: Option<&[u8]>,
        applied: Lsn,
        now: Timestamp,
        legacy_max_records: Option<u64>,
    ) -> Option<(Lsn, Box<[u8]>)> {
        let now_ms = timestamp_to_ms(now);
        if let Some(scope) = caller
            && self.scoped_count > 0
        {
            let key_32 = derive_idem_key_32(key, routing, Some(scope));
            if let Some(found) = self.probe_key32(key_32, now, now_ms) {
                return Some(found);
            }
        }
        if self.legacy_count > 0 {
            let key_32 = derive_idem_key_32(key, routing, None);
            if let Some((lsn, reply)) = self.probe_key32(key_32, now, now_ms)
                && legacy_max_records.is_none_or(|max| !legacy_expired(lsn, applied, max))
            {
                return Some((lsn, reply));
            }
        }
        None
    }

    fn copy_entries_into(&self, dst: &mut DiskTtlIdem, now: Timestamp) {
        let table = self.inner.config().table;
        let version = self.inner.store().version();
        let mut batch: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(1_024);
        let flush_chunk = |dst: &mut DiskTtlIdem, batch: &mut Vec<(Vec<u8>, Vec<u8>)>| {
            if batch.is_empty() {
                return;
            }
            let next_lsn = Lsn(dst.inner.store().position().0.saturating_add(1));
            if let Some(w) = dst.inner.store_mut().record_durable(next_lsn) {
                for (k, v) in batch.iter() {
                    w.put(table, k, v);
                }
            }
            let _ = dst.inner.store_mut().commit_durable();
            batch.clear();
        };
        let _ = version.range(table, KeyRange::all(), usize::MAX, &mut |k, v| {
            batch.push((k.to_vec(), v.to_vec()));
            if batch.len() >= 1_024 {
                flush_chunk(dst, &mut batch);
            }
        });
        flush_chunk(dst, &mut batch);
        let _ = dst.inner.recover(now);
        if !self.staged.is_empty() {
            let last_at = self.staged.last().map_or(now, |s| s.at);
            let _ = dst.inner.remember_key32_batch(
                last_at,
                self.staged
                    .iter()
                    .map(|s| (NamespaceId::DEFAULT, s.key_32, s.lsn, &s.reply[..])),
            );
        }
        dst.scoped_count = self.scoped_count;
        dst.legacy_count = self.legacy_count;
        dst.min_lsn = self.min_lsn;
    }
}

/// An idempotency key together with the hash of the routing key it was used
/// with and the hash of the scope of the callers it answers, or
/// [`EVERY_CALLER`]: where an entry is filed. The entry holds the routing key
/// and the scope themselves, which are what decide whether it is the command
/// asked about.
type Scoped = (IdemKey, u64, u64);

/// What files an entry that answers any caller, in place of the hash of a
/// scope.
const EVERY_CALLER: u64 = 0;

/// Where the table files one command: its idempotency key and the hashes of
/// its routing key and of its caller's scope, or [`EVERY_CALLER`] for a
/// caller whose scope was not taken. [`IdemTable::place`] computes them once
/// for a command, and the lookup and the insert of that command are both
/// given them, so its routing key and scope are hashed once to file it. An
/// entry that waits behind another at its place is found by another hash of
/// the same bytes, taken only while entries wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Place {
    key: IdemKey,
    routing: u64,
    scope: u64,
}

impl Place {
    /// The command's idempotency key.
    pub(crate) fn key(self) -> IdemKey {
        self.key
    }

    /// Where the command is filed for the callers of the scope it was taken
    /// with.
    fn scoped(self) -> Scoped {
        (self.key, self.routing, self.scope)
    }

    /// Where the command is filed for any caller.
    fn legacy(self) -> Scoped {
        (self.key, self.routing, EVERY_CALLER)
    }
}

/// What is remembered about one command.
pub(crate) struct Entry {
    /// Whom it answers and the routing key it was sent with, in one
    /// allocation: a number in the form of a record's lengths that is 0 for
    /// an entry that answers any caller and one more than the length of the
    /// scope otherwise, then the scope, then the routing key.
    held: Box<[u8]>,
    /// Where its record is.
    pub lsn: Lsn,
    /// The reply it got, encoded.
    pub reply: Box<[u8]>,
    /// Which insert into the table it was, counted from zero: what its place
    /// in the queue of the oldest is known by.
    seq: u64,
}

impl Entry {
    fn new(routing: &[u8], scope: Option<&[u8]>, lsn: Lsn, reply: &[u8], seq: u64) -> Entry {
        let mark = scope.map_or(0, |scope| scope.len() as u64 + 1);
        let scope = scope.unwrap_or_default();
        // Room for exactly what goes in, so that boxing it moves nothing.
        let mark_len = (u64::BITS - (mark | 1).leading_zeros()).div_ceil(7) as usize;
        let mut held = Vec::with_capacity(mark_len + scope.len() + routing.len());
        put_var(&mut held, mark);
        held.extend_from_slice(scope);
        held.extend_from_slice(routing);
        Entry {
            held: held.into_boxed_slice(),
            lsn,
            reply: reply.into(),
            seq,
        }
    }

    /// The scope of the callers it answers, or `None` when it answers any
    /// caller, and the routing key it was sent with.
    fn parts(&self) -> (Option<&[u8]>, &[u8]) {
        let (mut mark, mut used) = (0usize, 0);
        for &byte in self.held.iter().take(10) {
            mark |= usize::from(byte & 0x7f) << (7 * used);
            used += 1;
            if byte < 0x80 {
                break;
            }
        }
        let rest = &self.held[used..];
        match mark.checked_sub(1) {
            None => (None, rest),
            Some(len) => {
                let (scope, routing) = rest.split_at(len);
                (Some(scope), routing)
            }
        }
    }

    /// The routing key it was sent with.
    pub(crate) fn routing(&self) -> &[u8] {
        self.parts().1
    }

    /// The scope of the callers it answers: `None` for a command remembered
    /// from a record written before scopes, which answers any caller.
    pub(crate) fn scope(&self) -> Option<&[u8]> {
        self.parts().0
    }

    /// What the entry counts against the table's byte limit: its routing
    /// key, its scope and its reply.
    fn size(&self) -> usize {
        let (scope, routing) = self.parts();
        routing.len() + scope.map_or(0, <[u8]>::len) + self.reply.len()
    }
}

/// An entry whose place is held by an older entry with another routing key.
struct Waiting {
    entry: Entry,
    /// Its idempotency key, which with its routing key is what it is found
    /// by.
    idem: IdemKey,
    /// The entries waiting at the same place inserted just before and just
    /// after it.
    older: Option<u64>,
    newer: Option<u64>,
    /// The next older entry waiting at any place that is found by the same
    /// hash.
    same_hash: Option<u64>,
}

/// The oldest and the newest of the entries waiting at one place.
struct Line {
    oldest: u64,
    newest: u64,
}

/// Idempotency keys and the replies that go with them, oldest forgotten
/// first once the table is over its limits.
///
/// The same idempotency key under another routing key is another command,
/// even when the two routing keys have the same hash, and each such command
/// is remembered with its own reply. So is the same idempotency key and
/// routing key sent by callers of another scope, the tenant and principal
/// the engine was given with the command. An entry is `Scoped`, made from a
/// record that holds a scope, and answers callers of that scope only, or
/// `Legacy`, made from a record that holds none, and answers any caller. A
/// lookup takes the caller's scope and finds the caller's own entry first,
/// then a legacy one. The routing key's and the scope's bytes are compared on
/// every lookup, never only hashed, so a repeat of one command never gets
/// another's reply.
///
/// An entry is filed under its idempotency key, the hash of its routing key
/// and the hash of its scope, or [`EVERY_CALLER`] for a legacy one. The
/// oldest entry at a place holds it in `map`. Others with the same hashes
/// under the same idempotency key, which only a client that builds them can
/// send, wait in `waiting`, each in the line of its place, oldest first, so
/// that the oldest takes the place when the one holding it goes. They are
/// found through `names`, by a hash of the idempotency key, the routing key
/// and the scope made with the seeded hasher of `map`, which no client can
/// aim; a lookup there compares the waiting entry's own routing key and
/// scope, so `names` holds no copy of either. Each operation is then O(1)
/// expected, however many wait at one place. An entry at a place of its own
/// costs what it did when only the first routing key at a place was
/// remembered, and a lookup looks past `map` only while some entry waits,
/// and at the place of legacy entries only while the table holds one.
///
/// The table is rebuilt from the log on replay, in the same order, so a
/// restart remembers what the running partition remembered. Since the oldest
/// entry at a place always holds it, the entries listed oldest first and
/// inserted again make the same table.
///
/// The queue of the oldest knows each entry by the insert that made it, not
/// by its position in the log: a snapshot may hold one command twice at the
/// same position, and then only the later insert is the entry (D479).
pub(crate) struct IdemTable {
    /// The oldest entry at each place. Made in `new` and never replaced, so
    /// the seed of its hasher, which `names` is hashed by, holds for the
    /// table's life.
    map: HashMap<Scoped, Entry>,
    /// The entries waiting behind the one holding their place, by the insert
    /// that made them.
    waiting: HashMap<u64, Waiting>,
    /// The line of entries waiting at each place where any wait.
    lines: HashMap<Scoped, Line>,
    /// The newest waiting entry found by each hash of an idempotency key and
    /// a routing key. The others with the same hash follow it by
    /// `same_hash`.
    names: HashMap<u64, u64>,
    order: VecDeque<(u64, Scoped)>,
    /// The number of inserts so far, which numbers the next.
    inserts: u64,
    bytes: usize,
    /// How many of the entries are legacy ones.
    legacy: usize,
    /// Legacy entries recorded while age-out is configured: `(lsn, seq, place)`.
    /// Empty and unallocated when `legacy_max_records` is `None` or no legacy
    /// entry is held.
    legacy_order: VecDeque<(Lsn, u64, Scoped)>,
    /// Whether `legacy_order` is already sorted non-decreasing by `lsn`.
    legacy_ordered: bool,
    /// Maximum age of a legacy entry in committed records (`applied - lsn < max`).
    /// `None` keeps legacy entries until normal count or byte eviction.
    legacy_max_records: Option<u64>,
    /// Whether live entries in `order` are non-decreasing by `lsn`.
    ordered_by_lsn: bool,
    /// Last inserted `lsn`, used to maintain `ordered_by_lsn`.
    last_lsn: Lsn,
    max_entries: usize,
    max_bytes: usize,
    ttl_disk: Option<Box<DiskTtlIdem>>,
    /// What files a routing key and a scope: `hash64`, or a hash the tests
    /// of this module choose, so that they can put many routing keys and
    /// scopes at one place.
    #[cfg(test)]
    hash: fn(&[u8]) -> u64,
    /// What the tests of this module make of the hash an entry waiting behind
    /// another is found by: that hash, or one value for all, so that every
    /// such entry is found through one chain, as entries whose hashes meet
    /// are.
    #[cfg(test)]
    names_hash: fn(u64) -> u64,
}

/// Whether `entry` is the command sent with routing key `routing` by callers
/// of `scope`, or, for `None`, one that answers any caller. The tests of
/// this module count how often the table compares.
fn same(entry: &Entry, routing: &[u8], scope: Option<&[u8]>) -> bool {
    #[cfg(test)]
    tests::COMPARED.with(|c| c.set(c.get() + 1));
    entry.parts() == (scope, routing)
}

/// Whether a legacy entry recorded at `recorded` has reached or passed
/// `max_records` committed records at partition position `current`.
#[inline]
fn legacy_expired(recorded: Lsn, current: Lsn, max_records: u64) -> bool {
    current.0.saturating_sub(recorded.0) >= max_records
}

impl IdemTable {
    pub(crate) fn new(max_entries: usize, max_bytes: usize) -> IdemTable {
        IdemTable {
            map: HashMap::new(),
            waiting: HashMap::new(),
            lines: HashMap::new(),
            names: HashMap::new(),
            order: VecDeque::new(),
            inserts: 0,
            bytes: 0,
            legacy: 0,
            legacy_order: VecDeque::new(),
            legacy_ordered: true,
            legacy_max_records: None,
            ordered_by_lsn: true,
            last_lsn: Lsn::ZERO,
            max_entries,
            max_bytes,
            ttl_disk: None,
            #[cfg(test)]
            hash: hash64,
            #[cfg(test)]
            names_hash: std::convert::identity,
        }
    }

    /// Configured maximum age of a legacy entry in committed records, if any.
    pub(crate) fn legacy_max_records(&self) -> Option<u64> {
        self.legacy_max_records
    }

    /// Whether a legacy entry recorded at `recorded` is expired at `applied`.
    #[inline]
    fn is_legacy_expired(&self, recorded: Lsn, applied: Lsn) -> bool {
        self.legacy_max_records
            .is_some_and(|max| legacy_expired(recorded, applied, max))
    }

    /// Configures legacy entry age-out and immediately drops any legacy entries
    /// already expired at `applied`.
    pub(crate) fn set_legacy_max_records(&mut self, max_records: Option<u64>, applied: Lsn) {
        let was_tracking = self.legacy_max_records.is_some();
        self.legacy_max_records = max_records;
        if max_records.is_none() || self.legacy == 0 {
            self.legacy_order.clear();
            self.legacy_ordered = true;
            if max_records.is_none() || self.legacy_order.capacity() > 64 {
                self.legacy_order.shrink_to_fit();
            }
            return;
        }
        if !was_tracking {
            self.legacy_order.clear();
            self.legacy_order.reserve(self.legacy);
            self.legacy_ordered = true;
            let mut prev = Lsn::ZERO;
            let mut has_prev = false;
            for &(seq, k) in &self.order {
                if let Some(entry) = Self::find(&self.map, &self.waiting, seq, k)
                    && entry.scope().is_none()
                {
                    if has_prev && entry.lsn < prev {
                        self.legacy_ordered = false;
                    }
                    prev = entry.lsn;
                    has_prev = true;
                    self.legacy_order.push_back((entry.lsn, seq, k));
                }
            }
        }
        self.evict_legacy(applied);
    }

    /// Drops every legacy entry whose age at `current` has reached
    /// `legacy_max_records`. Returns immediately when no legacy entry is held
    /// or no bound is configured.
    #[inline]
    pub(crate) fn evict_legacy(&mut self, current: Lsn) {
        if self.legacy == 0 {
            return;
        }
        let Some(max) = self.legacy_max_records else {
            return;
        };
        self.evict_legacy_slow(current, max);
    }

    #[cold]
    fn evict_legacy_slow(&mut self, current: Lsn, max: u64) {
        if !self.legacy_ordered {
            self.legacy_order
                .make_contiguous()
                .sort_unstable_by_key(|&(lsn, seq, _)| (lsn, seq));
            self.legacy_ordered = true;
        }
        let mut dropped = false;
        while let Some(&(lsn, seq, k)) = self.legacy_order.front() {
            if !legacy_expired(lsn, current, max) {
                break;
            }
            self.legacy_order.pop_front();
            self.take(seq, k);
            dropped = true;
        }
        if self.len() == 0 {
            self.order.clear();
        } else if dropped && self.order.len() > 2 * self.len() + 64 {
            let (map, waiting) = (&self.map, &self.waiting);
            self.order
                .retain(|&(seq, k)| Self::find(map, waiting, seq, k).is_some());
        }
        if dropped && self.legacy_order.capacity() > 4 * self.legacy + 128 {
            self.legacy_order.shrink_to(2 * self.legacy + 64);
        }
    }

    /// A table that files a routing key by `hash` instead of `hash64`.
    #[cfg(test)]
    fn with_hash(max_entries: usize, max_bytes: usize, hash: fn(&[u8]) -> u64) -> IdemTable {
        IdemTable::with_hashes(max_entries, max_bytes, hash, std::convert::identity)
    }

    /// A table that files a routing key by `hash` instead of `hash64`, and
    /// finds an entry waiting behind another by what `names_hash` makes of
    /// the hash it would be found by.
    #[cfg(test)]
    fn with_hashes(
        max_entries: usize,
        max_bytes: usize,
        hash: fn(&[u8]) -> u64,
        names_hash: fn(u64) -> u64,
    ) -> IdemTable {
        IdemTable {
            hash,
            names_hash,
            ..IdemTable::new(max_entries, max_bytes)
        }
    }

    /// Where the command sent with idempotency key `key` and routing key
    /// `routing` by callers of `scope` is filed, or with `None` where it is
    /// filed for any caller. Only here are a routing key and a scope hashed
    /// to file a command; `name` hashes them again only to find an entry
    /// that waits behind another at its place.
    pub(crate) fn place(&self, key: IdemKey, routing: &[u8], scope: Option<&[u8]>) -> Place {
        #[cfg(not(test))]
        let hash = hash64;
        #[cfg(test)]
        let hash = self.hash;
        Place {
            key,
            routing: hash(routing),
            scope: scope.map_or(EVERY_CALLER, hash),
        }
    }

    /// The memory the table has taken for places held by more than one
    /// routing key, counted in entries it has room for.
    #[cfg(test)]
    fn room_for_shared_places(&self) -> usize {
        self.waiting.capacity() + self.lines.capacity() + self.names.capacity()
    }

    /// The hash that the entry waiting for the command sent with idempotency
    /// key `key` and routing key `routing` by callers of `scope` is found by
    /// in `names`.
    fn name(&self, key: IdemKey, routing: &[u8], scope: Option<&[u8]>) -> u64 {
        #[cfg(not(test))]
        let names_hash = std::convert::identity::<u64>;
        #[cfg(test)]
        let names_hash = self.names_hash;
        names_hash(self.map.hasher().hash_one((key, routing, scope)))
    }

    /// What answers a caller of scope `caller` that sends idempotency key
    /// `key` with routing key `routing`: as [`IdemTable::get_at`] answers it.
    #[cfg(test)]
    pub(crate) fn get(&self, key: IdemKey, routing: &[u8], caller: &[u8]) -> Option<&Entry> {
        self.get_at_lsn(key, routing, caller, Lsn::ZERO)
    }

    /// As [`IdemTable::get`], evaluating legacy entry age-out at `applied`.
    #[cfg(test)]
    fn get_at_lsn(
        &self,
        key: IdemKey,
        routing: &[u8],
        caller: &[u8],
        applied: Lsn,
    ) -> Option<&Entry> {
        self.get_at(
            self.place(key, routing, Some(caller)),
            routing,
            Some(caller),
            applied,
        )
    }

    /// What answers a caller of scope `caller` that sends the command filed
    /// at `place` with routing key `routing` when the partition has applied up
    /// to `applied`: the command it sent with them, or else an unexpired one
    /// remembered from a record written before scopes, which answers any
    /// caller. `None` if neither is remembered. `place` is the one
    /// [`IdemTable::place`] gives for them. A caller whose scope was not taken,
    /// `None`, can be answered only while the table holds no entry for one
    /// scope, and then only by an entry for any caller.
    pub(crate) fn get_at(
        &self,
        place: Place,
        routing: &[u8],
        caller: Option<&[u8]>,
        applied: Lsn,
    ) -> Option<&Entry> {
        debug_assert_eq!(place, self.place(place.key, routing, caller));
        debug_assert!(caller.is_some() || self.legacy == self.len());
        if let Some(caller) = caller
            && self.legacy < self.len()
            && let Some(entry) = self.exact(place.scoped(), routing, Some(caller))
        {
            return Some(entry);
        }
        if self.legacy > 0
            && let Some(entry) = self.exact(place.legacy(), routing, None)
            && !self.is_legacy_expired(entry.lsn, applied)
        {
            return Some(entry);
        }
        None
    }

    /// The command filed at `k` that was sent with routing key `routing` by
    /// callers of `scope`, or with `None` the one that answers any caller,
    /// if it is remembered.
    fn exact(&self, k: Scoped, routing: &[u8], scope: Option<&[u8]>) -> Option<&Entry> {
        let held = self.map.get(&k)?;
        if same(held, routing, scope) {
            return Some(held);
        }
        let seq = self.waiting_for(k.0, routing, scope)?;
        self.waiting.get(&seq).map(|w| &w.entry)
    }

    /// The insert that made the entry waiting for the command sent with
    /// idempotency key `key` and routing key `routing` by callers of
    /// `scope`, if one waits.
    fn waiting_for(&self, key: IdemKey, routing: &[u8], scope: Option<&[u8]>) -> Option<u64> {
        if self.names.is_empty() {
            return None;
        }
        let mut next = self.names.get(&self.name(key, routing, scope)).copied();
        while let Some(seq) = next {
            let w = self.waiting.get(&seq)?;
            if w.idem == key && same(&w.entry, routing, scope) {
                return Some(seq);
            }
            next = w.same_hash;
        }
        None
    }

    /// Counts `entry` in, as it is filed.
    fn count(&mut self, entry: &Entry) {
        self.bytes += entry.size();
        self.legacy += usize::from(entry.scope().is_none());
    }

    /// Counts `entry` out, as it goes.
    fn uncount(&mut self, entry: &Entry) {
        self.bytes -= entry.size();
        if entry.scope().is_none() {
            self.legacy -= 1;
            if self.legacy == 0 && !self.legacy_order.is_empty() {
                self.legacy_order.clear();
                self.legacy_ordered = true;
            }
            if self.legacy == 0 && self.legacy_order.capacity() > 64 {
                self.legacy_order.shrink_to_fit();
            }
        }
    }

    pub(crate) fn set_ttl_store(
        &mut self,
        store: Box<dyn StateStore>,
        config: TtlIdemConfig,
        factory: Option<IdemStoreFactory>,
        at: Timestamp,
    ) {
        let mut dt = DiskTtlIdem::new(store, config, factory);
        if !self.map.is_empty() || !self.waiting.is_empty() {
            let existing: Vec<(IdemKey, Option<Vec<u8>>, Vec<u8>, Lsn, Vec<u8>)> = self
                .entries()
                .map(|(k, e)| {
                    (
                        k,
                        e.scope().map(<[u8]>::to_vec),
                        e.routing().to_vec(),
                        e.lsn,
                        e.reply.to_vec(),
                    )
                })
                .collect();
            self.map.clear();
            self.map.shrink_to_fit();
            self.waiting.clear();
            self.waiting.shrink_to_fit();
            self.lines.clear();
            self.lines.shrink_to_fit();
            self.names.clear();
            self.names.shrink_to_fit();
            self.order.clear();
            self.order.shrink_to_fit();
            self.legacy_order.clear();
            self.legacy_order.shrink_to_fit();
            self.bytes = 0;
            self.legacy = 0;
            for (k, scope, routing, lsn, reply) in existing {
                dt.insert(
                    k,
                    &routing,
                    scope.as_deref(),
                    lsn,
                    &reply,
                    at,
                    self.max_bytes,
                );
            }
            dt.flush_staged();
        }
        self.ttl_disk = Some(Box::new(dt));
    }

    pub(crate) fn ttl_factory(&self) -> Option<IdemStoreFactory> {
        self.ttl_disk.as_ref().and_then(|d| d.factory.clone())
    }

    pub(crate) fn ttl_ram_len(&self) -> Option<usize> {
        self.ttl_disk
            .as_ref()
            .map(|d| d.inner.ram_len().saturating_add(d.staged.len()))
    }

    pub(crate) fn ttl_spilled_count(&self) -> Option<u64> {
        self.ttl_disk.as_ref().map(|d| d.inner.spilled_count())
    }

    pub(crate) fn ttl_stats(&self) -> Option<TtlIdemStats> {
        self.ttl_disk.as_ref().map(|d| d.inner.stats())
    }

    pub(crate) fn flush_pending(&mut self) {
        if let Some(d) = self.ttl_disk.as_mut() {
            d.flush_staged();
        }
    }

    pub(crate) fn clone_ttl_into(&self, dst: &mut IdemTable, now: Timestamp) {
        if let (Some(src_d), Some(dst_d)) = (self.ttl_disk.as_ref(), dst.ttl_disk.as_mut()) {
            src_d.copy_entries_into(dst_d, now);
        }
    }

    pub(crate) fn has_ttl_disk(&self) -> bool {
        self.ttl_disk.is_some()
    }

    pub(crate) fn lookup_ttl_owned(
        &mut self,
        place: Place,
        routing: &[u8],
        caller: Option<&[u8]>,
        applied: Lsn,
        now: Timestamp,
    ) -> Option<(Lsn, Box<[u8]>)> {
        let legacy_max = self.legacy_max_records;
        self.ttl_disk
            .as_mut()?
            .lookup(place.key, routing, caller, applied, now, legacy_max)
    }

    pub(crate) fn len(&self) -> usize {
        match &self.ttl_disk {
            Some(d) => d.len(),
            None => self.map.len() + self.waiting.len(),
        }
    }

    pub(crate) fn snapshot_len(&self) -> usize {
        self.map.len() + self.waiting.len()
    }

    /// How many of the entries answer the callers of one scope only.
    pub(crate) fn scoped(&self) -> usize {
        match &self.ttl_disk {
            Some(d) => d.scoped_count,
            None => self.len() - self.legacy,
        }
    }

    /// The lowest `lsn` among all currently remembered entries, or `None` when
    /// the table is empty. Runs in O(1) amortized time when entries were
    /// inserted in non-decreasing `lsn` order.
    pub(crate) fn oldest_lsn(&self) -> Option<Lsn> {
        if let Some(d) = &self.ttl_disk {
            return (d.len() > 0).then_some(d.min_lsn.unwrap_or(Lsn(1)));
        }
        if self.len() == 0 {
            return None;
        }
        if self.ordered_by_lsn {
            self.order
                .iter()
                .find_map(|&(seq, k)| Self::find(&self.map, &self.waiting, seq, k).map(|e| e.lsn))
        } else {
            self.order
                .iter()
                .filter_map(|&(seq, k)| Self::find(&self.map, &self.waiting, seq, k).map(|e| e.lsn))
                .min()
        }
    }

    /// Remembers the command sent with idempotency key `key` and routing key
    /// `routing` by callers of `scope`, or with `None` for any caller,
    /// recorded at `lsn`, and its reply: as [`IdemTable::insert_at`] does.
    #[cfg(test)]
    pub(crate) fn insert(
        &mut self,
        key: IdemKey,
        routing: &[u8],
        scope: Option<&[u8]>,
        lsn: Lsn,
        reply: &[u8],
    ) {
        self.insert_at(self.place(key, routing, scope), routing, scope, lsn, reply);
    }

    /// Remembers the command filed at `place`, sent with routing key
    /// `routing` by callers of `scope`, or with `None` for any caller,
    /// recorded at `lsn`, and its reply. It takes the place of the entry of
    /// the same command only: of the same key, routing key and scope.
    /// `place` is the one [`IdemTable::place`] gives for the key, the routing
    /// key and `scope`, or for a `scope` of `None` with any caller's scope.
    pub(crate) fn insert_at_with_time(
        &mut self,
        place: Place,
        routing: &[u8],
        scope: Option<&[u8]>,
        lsn: Lsn,
        reply: &[u8],
        at: Timestamp,
    ) {
        if let Some(d) = self.ttl_disk.as_mut() {
            d.insert(place.key, routing, scope, lsn, reply, at, self.max_bytes);
            return;
        }
        self.insert_at(place, routing, scope, lsn, reply);
    }

    pub(crate) fn insert_at(
        &mut self,
        place: Place,
        routing: &[u8],
        scope: Option<&[u8]>,
        lsn: Lsn,
        reply: &[u8],
    ) {
        if self.max_entries == 0 {
            return;
        }
        let key = place.key;
        let k = if scope.is_some() {
            place.scoped()
        } else {
            place.legacy()
        };
        debug_assert_eq!(k, self.place(key, routing, scope).scoped());
        if scope.is_none() && self.legacy_max_records == Some(0) {
            if let Some(seq) = self.exact(k, routing, scope).map(|e| e.seq) {
                self.take(seq, k);
            }
            return;
        }
        if routing.len() + scope.map_or(0, <[u8]>::len) + reply.len() > self.max_bytes {
            // A command that can never fit is not remembered, and nothing
            // else is forgotten to make room for it. An older reply for the
            // same command would be stale, so it goes.
            if let Some(seq) = self.exact(k, routing, scope).map(|e| e.seq) {
                self.take(seq, k);
            }
            return;
        }
        let seq = self.inserts;
        self.inserts += 1;
        let entry = Entry::new(routing, scope, lsn, reply, seq);
        self.count(&entry);
        match self.map.get_mut(&k) {
            None => {
                self.map.insert(k, entry);
            }
            Some(held) => {
                let mine = same(held, routing, scope);
                let held_seq = held.seq;
                if mine && (self.lines.is_empty() || !self.lines.contains_key(&k)) {
                    // The command holds its place alone.
                    let old = std::mem::replace(held, entry);
                    self.uncount(&old);
                } else {
                    // Another routing key or scope with the same hashes holds
                    // the place, or this command does with others waiting
                    // behind it. The command's older entry goes, and the new
                    // one, the newest at the place, waits behind the oldest.
                    let old = if mine {
                        Some(held_seq)
                    } else {
                        self.waiting_for(key, routing, scope)
                    };
                    if let Some(old) = old {
                        self.take(old, k);
                    }
                    self.push_waiting(k, key, entry);
                }
            }
        }
        self.order.push_back((seq, k));
        if lsn < self.last_lsn {
            self.ordered_by_lsn = false;
        } else {
            self.last_lsn = lsn;
        }
        if scope.is_none() && self.legacy_max_records.is_some() {
            if self
                .legacy_order
                .back()
                .is_some_and(|&(prev, _, _)| prev > lsn)
            {
                self.legacy_ordered = false;
            }
            self.legacy_order.push_back((lsn, seq, k));
        }
        while self.len() > self.max_entries || self.bytes > self.max_bytes {
            let Some((seq, k)) = self.order.pop_front() else {
                break;
            };
            // An entry in the queue may be for a key that has since been
            // recorded again; only the current one counts.
            self.take(seq, k);
        }
        if self.order.len() > 2 * self.max_entries + 64 {
            let (map, waiting) = (&self.map, &self.waiting);
            self.order
                .retain(|&(seq, k)| Self::find(map, waiting, seq, k).is_some());
        }
        if self.legacy > 0
            && self.legacy_max_records.is_some()
            && self.legacy_order.len() > 2 * self.legacy + 64
        {
            let (map, waiting) = (&self.map, &self.waiting);
            self.legacy_order
                .retain(|&(_, seq, k)| Self::find(map, waiting, seq, k).is_some());
            if self.legacy_order.capacity() > 4 * self.legacy + 128 {
                self.legacy_order.shrink_to(2 * self.legacy + 64);
            }
        }
    }

    /// Puts `entry`, of idempotency key `key`, last in the line of those
    /// waiting at place `k`, which an older entry holds.
    fn push_waiting(&mut self, k: Scoped, key: IdemKey, entry: Entry) {
        let seq = entry.seq;
        let older = match self.lines.get_mut(&k) {
            Some(line) => {
                let older = line.newest;
                line.newest = seq;
                if let Some(w) = self.waiting.get_mut(&older) {
                    w.newer = Some(seq);
                }
                Some(older)
            }
            None => {
                self.lines.insert(
                    k,
                    Line {
                        oldest: seq,
                        newest: seq,
                    },
                );
                None
            }
        };
        let name = self.name(key, entry.routing(), entry.scope());
        let same_hash = self.names.insert(name, seq);
        self.waiting.insert(
            seq,
            Waiting {
                entry,
                idem: key,
                older,
                newer: None,
                same_hash,
            },
        );
    }

    /// The entries, oldest first, with their idempotency keys.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (IdemKey, &Entry)> {
        self.order
            .iter()
            .filter_map(|&(seq, k)| Self::find(&self.map, &self.waiting, seq, k).map(|e| (k.0, e)))
    }

    /// The entry that insert `seq` made at place `k`, if it is still held.
    fn find<'a>(
        map: &'a HashMap<Scoped, Entry>,
        waiting: &'a HashMap<u64, Waiting>,
        seq: u64,
        k: Scoped,
    ) -> Option<&'a Entry> {
        match map.get(&k) {
            Some(held) if held.seq == seq => Some(held),
            Some(_) if !waiting.is_empty() => waiting.get(&seq).map(|w| &w.entry),
            _ => None,
        }
    }

    /// Forgets the entry that insert `seq` made at place `k`, if it is still
    /// held. When it held the place, the oldest of those waiting there takes
    /// it.
    fn take(&mut self, seq: u64, k: Scoped) {
        let Some(held) = self.map.get(&k) else {
            return;
        };
        if held.seq == seq {
            let gone = match self.oldest_waiting(k) {
                Some(next) => self.map.insert(k, next),
                None => self.map.remove(&k),
            };
            if let Some(gone) = gone {
                self.uncount(&gone);
            }
        } else if let Some(gone) = self.unlink(seq, k) {
            self.uncount(&gone.entry);
        }
    }

    /// Takes the oldest entry waiting at place `k` out of its line, if one
    /// waits there.
    fn oldest_waiting(&mut self, k: Scoped) -> Option<Entry> {
        if self.lines.is_empty() {
            return None;
        }
        let oldest = self.lines.get(&k)?.oldest;
        self.unlink(oldest, k).map(|w| w.entry)
    }

    /// Takes the entry that insert `seq` made out of the line at place `k`
    /// and out of `names`, if it waits. Each step touches only its
    /// neighbours, so it costs the same wherever in the line it is.
    fn unlink(&mut self, seq: u64, k: Scoped) -> Option<Waiting> {
        if self.waiting.is_empty() {
            return None;
        }
        let w = self.waiting.remove(&seq)?;
        if let Some(o) = w.older
            && let Some(older) = self.waiting.get_mut(&o)
        {
            older.newer = w.newer;
        }
        if let Some(n) = w.newer
            && let Some(newer) = self.waiting.get_mut(&n)
        {
            newer.older = w.older;
        }
        match (w.older, w.newer) {
            (None, None) => {
                self.lines.remove(&k);
            }
            (None, Some(n)) => {
                if let Some(line) = self.lines.get_mut(&k) {
                    line.oldest = n;
                }
            }
            (Some(o), None) => {
                if let Some(line) = self.lines.get_mut(&k) {
                    line.newest = o;
                }
            }
            (Some(_), Some(_)) => {}
        }
        // Out of the chain of those found by the same hash: it is first
        // there unless names whose hashes meet followed it.
        let name = self.name(w.idem, w.entry.routing(), w.entry.scope());
        match self.names.get(&name).copied() {
            Some(first) if first == seq => match w.same_hash {
                Some(next) => {
                    self.names.insert(name, next);
                }
                None => {
                    self.names.remove(&name);
                }
            },
            Some(first) => {
                let mut at = first;
                while let Some(before) = self.waiting.get_mut(&at) {
                    match before.same_hash {
                        Some(next) if next == seq => {
                            before.same_hash = w.same_hash;
                            break;
                        }
                        Some(next) => at = next,
                        None => break,
                    }
                }
            }
            None => {}
        }
        Some(w)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    thread_local! {
        /// How many times the table has compared an entry with what it was
        /// asked for on this thread.
        pub(super) static COMPARED: Cell<u64> = const { Cell::new(0) };
    }

    /// The scope of the callers of the tests that remember commands for any
    /// caller, as tables did before scopes: any scope finds such a command.
    const ANY_CALLER: &[u8] = b"\x00";

    /// Two routing keys that differ and have the same hash.
    fn colliding() -> ([u8; 8], [u8; 8]) {
        let one = 0xc9d5_0fcf_987e_dbc1u64.to_le_bytes();
        let two = 0x6849_f0ea_c080_7b28u64.to_le_bytes();
        assert_ne!(one, two);
        assert_eq!(hash64(&one), hash64(&two));
        (one, two)
    }

    #[test]
    fn forgets_the_oldest_first() {
        let mut t = IdemTable::new(3, 1000);
        for i in 1..=5u64 {
            t.insert(IdemKey(i as u128), b"", None, Lsn(i), &[i as u8; 10]);
        }
        assert_eq!(t.len(), 3);
        assert!(
            t.get(IdemKey(1), b"", ANY_CALLER).is_none()
                && t.get(IdemKey(2), b"", ANY_CALLER).is_none()
        );
        assert_eq!(t.get(IdemKey(5), b"", ANY_CALLER).unwrap().lsn, Lsn(5));
        let keys: Vec<u128> = t.entries().map(|(k, _)| k.0).collect();
        assert_eq!(keys, vec![3, 4, 5]);
    }

    #[test]
    fn keeps_within_its_byte_limit() {
        let mut t = IdemTable::new(100, 25);
        for i in 1..=4u64 {
            t.insert(IdemKey(i as u128), b"", None, Lsn(i), &[0u8; 10]);
        }
        assert_eq!(t.len(), 2);
        t.insert(IdemKey(9), b"", None, Lsn(9), &[0u8; 100]);
        assert!(
            t.get(IdemKey(9), b"", ANY_CALLER).is_none(),
            "a reply over the limit is not kept"
        );
        assert_eq!(
            t.len(),
            2,
            "nothing else is forgotten to make room for a reply that cannot fit"
        );
        assert!(
            t.get(IdemKey(3), b"", ANY_CALLER).is_some()
                && t.get(IdemKey(4), b"", ANY_CALLER).is_some()
        );
        assert_eq!(t.bytes, 20);
    }

    #[test]
    fn the_routing_key_counts_against_the_byte_limit() {
        let mut t = IdemTable::new(100, 25);
        t.insert(IdemKey(1), b"0123456789", None, Lsn(1), &[0u8; 10]);
        assert_eq!(t.bytes, 20);
        t.insert(IdemKey(2), b"0123456789", None, Lsn(2), &[0u8; 10]);
        assert!(t.get(IdemKey(1), b"0123456789", ANY_CALLER).is_none());
        assert_eq!(t.bytes, 20);
        t.insert(IdemKey(3), &[7u8; 20], None, Lsn(3), &[0u8; 10]);
        assert!(
            t.get(IdemKey(3), &[7u8; 20], ANY_CALLER).is_none(),
            "30 bytes cannot fit"
        );
        assert_eq!((t.len(), t.bytes), (1, 20));
    }

    #[test]
    fn a_key_whose_new_reply_cannot_fit_is_forgotten() {
        let mut t = IdemTable::new(100, 25);
        t.insert(IdemKey(1), b"", None, Lsn(1), &[0u8; 10]);
        t.insert(IdemKey(2), b"", None, Lsn(2), &[0u8; 10]);
        t.insert(IdemKey(1), b"", None, Lsn(3), &[0u8; 100]);
        assert!(
            t.get(IdemKey(1), b"", ANY_CALLER).is_none(),
            "no stale reply is left"
        );
        assert!(t.get(IdemKey(2), b"", ANY_CALLER).is_some());
        assert_eq!(t.bytes, 10);
        let keys: Vec<u128> = t.entries().map(|(k, _)| k.0).collect();
        assert_eq!(keys, vec![2]);
    }

    #[test]
    fn a_key_recorded_again_counts_once() {
        let mut t = IdemTable::new(2, 1000);
        t.insert(IdemKey(1), b"", None, Lsn(1), b"a");
        t.insert(IdemKey(1), b"", None, Lsn(2), b"bb");
        t.insert(IdemKey(2), b"", None, Lsn(3), b"c");
        assert_eq!(t.len(), 2);
        assert_eq!(&*t.get(IdemKey(1), b"", ANY_CALLER).unwrap().reply, b"bb");
        t.insert(IdemKey(3), b"", None, Lsn(4), b"d");
        assert!(t.get(IdemKey(1), b"", ANY_CALLER).is_none());
        assert_eq!(t.bytes, 2);
        for i in 0..1000u64 {
            t.insert(IdemKey(7), b"", None, Lsn(10 + i), b"x");
        }
        assert!(t.order.len() < 200, "stale queue entries are cleared out");
    }

    #[test]
    fn a_command_inserted_twice_at_one_position_is_one_entry() {
        // From a snapshot found by fuzzing, which remembered one command
        // twice at the same position. Both inserts were taken for the entry,
        // so the table listed it twice and counted it once, and the next
        // snapshot of the partition did not restore.
        let mut t = IdemTable::new(10, 1000);
        t.insert(IdemKey(1), b"alice", None, Lsn(1), b"100");
        t.insert(IdemKey(0), b"alice", None, Lsn(0), b"");
        t.insert(IdemKey(0), b"alice", None, Lsn(0), b"");
        assert_eq!((t.len(), t.entries().count()), (2, 2));
        t.insert(IdemKey(0), b"alice", None, Lsn(2), b"b");
        t.insert(IdemKey(0), b"alice", None, Lsn(0), b"c");
        assert_eq!((t.len(), t.entries().count()), (2, 2));
        assert_eq!(
            &*t.get(IdemKey(0), b"alice", ANY_CALLER).unwrap().reply,
            b"c"
        );
        let keys: Vec<u128> = t.entries().map(|(k, _)| k.0).collect();
        assert_eq!(keys, vec![1, 0]);

        // The entry is the later insert, so what came between it and the
        // earlier one is forgotten first.
        let mut t = IdemTable::new(2, 1000);
        t.insert(IdemKey(1), b"", None, Lsn(1), b"a");
        t.insert(IdemKey(2), b"", None, Lsn(2), b"b");
        t.insert(IdemKey(1), b"", None, Lsn(1), b"a");
        t.insert(IdemKey(3), b"", None, Lsn(3), b"c");
        assert!(t.get(IdemKey(2), b"", ANY_CALLER).is_none());
        assert!(
            t.get(IdemKey(1), b"", ANY_CALLER).is_some()
                && t.get(IdemKey(3), b"", ANY_CALLER).is_some()
        );
        assert_eq!(t.bytes, 2);
    }

    #[test]
    fn the_same_key_for_another_routing_key_is_another_command() {
        let mut t = IdemTable::new(10, 1000);
        t.insert(IdemKey(1), b"seven", None, Lsn(1), b"7");
        t.insert(IdemKey(1), b"eight", None, Lsn(2), b"8");
        assert_eq!(t.len(), 2);
        assert_eq!(
            &*t.get(IdemKey(1), b"seven", ANY_CALLER).unwrap().reply,
            b"7"
        );
        assert_eq!(
            &*t.get(IdemKey(1), b"eight", ANY_CALLER).unwrap().reply,
            b"8"
        );
        assert!(t.get(IdemKey(1), b"nine", ANY_CALLER).is_none());
    }

    #[test]
    fn routing_keys_with_the_same_hash_never_share_a_reply() {
        let (one, two) = colliding();
        let mut t = IdemTable::new(10, 1000);
        t.insert(IdemKey(1), &one, None, Lsn(1), b"first");
        assert!(t.get(IdemKey(1), &two, ANY_CALLER).is_none());
        // The second is remembered beside the first, and each keeps its own
        // reply.
        t.insert(IdemKey(1), &two, None, Lsn(2), b"second");
        assert_eq!(
            &*t.get(IdemKey(1), &two, ANY_CALLER).unwrap().reply,
            b"second"
        );
        assert_eq!(
            &*t.get(IdemKey(1), &one, ANY_CALLER).unwrap().reply,
            b"first"
        );
        assert_eq!((t.len(), t.bytes), (2, 8 + 5 + 8 + 6));
    }

    /// What `t` lists, oldest first: each entry's idempotency key, routing
    /// key, position and reply.
    fn listed(t: &IdemTable) -> Vec<Listed> {
        t.entries()
            .map(|(k, e)| {
                let scope = e.scope().map(<[u8]>::to_vec);
                (k.0, e.routing().to_vec(), scope, e.lsn, e.reply.to_vec())
            })
            .collect()
    }

    /// An entry as [`listed`] gives it: its idempotency key, routing key,
    /// scope, position and reply.
    type Listed = (u128, Vec<u8>, Option<Vec<u8>>, Lsn, Vec<u8>);

    /// The table a snapshot of `t` restores: its entries inserted again, in
    /// order, into a table of the same limits that files routing keys and
    /// finds waiting entries the same way.
    fn restored(t: &IdemTable) -> IdemTable {
        let mut copy = IdemTable::with_hashes(t.max_entries, t.max_bytes, t.hash, t.names_hash);
        for (k, e) in t.entries() {
            copy.insert(k, e.routing(), e.scope(), e.lsn, &e.reply);
        }
        copy
    }

    /// Checks that `t` counts what it lists, that the oldest entry at each
    /// place holds it, and that a snapshot of it restores the same table.
    fn consistent(t: &IdemTable) {
        assert_eq!(
            t.len(),
            t.entries().count(),
            "the table counts other than it lists"
        );
        let bytes: usize = t.entries().map(|(_, e)| e.size()).sum();
        assert_eq!(t.bytes, bytes, "the table counts other bytes than it lists");
        let legacy = t.entries().filter(|(_, e)| e.scope().is_none()).count();
        assert_eq!(
            t.legacy, legacy,
            "the table counts other legacy entries than it lists"
        );
        if t.legacy_max_records.is_none() || t.legacy == 0 {
            assert!(
                t.legacy_order.is_empty(),
                "legacy age-out queue retained entries when inactive or empty"
            );
        } else {
            let tracked: std::collections::HashSet<(Lsn, u64, Scoped)> =
                t.legacy_order.iter().copied().collect();
            for (k, e) in t.entries() {
                if e.scope().is_none() {
                    let place = t.place(k, e.routing(), None).legacy();
                    assert!(
                        tracked.contains(&(e.lsn, e.seq, place)),
                        "live legacy entry missing from legacy age-out queue"
                    );
                }
            }
            if t.legacy_ordered {
                let mut prev = None;
                for &(lsn, _, _) in &t.legacy_order {
                    if let Some(before) = prev {
                        assert!(before <= lsn, "legacy queue marked sorted out of order");
                    }
                    prev = Some(lsn);
                }
            }
        }
        let mut places = std::collections::HashSet::new();
        for (k, e) in t.entries() {
            let place = t.place(k, e.routing(), e.scope()).scoped();
            if places.insert(place) {
                assert_eq!(
                    t.map.get(&place).map(|held| held.seq),
                    Some(e.seq),
                    "a place is held by an entry newer than the oldest there"
                );
            }
        }
        let copy = restored(t);
        assert_eq!(
            listed(&copy),
            listed(t),
            "a snapshot restores another table"
        );
        assert_eq!((copy.len(), copy.bytes), (t.len(), t.bytes));
        for (k, e) in t.entries() {
            let found = t
                .exact(
                    t.place(k, e.routing(), e.scope()).scoped(),
                    e.routing(),
                    e.scope(),
                )
                .expect("a listed entry is found");
            assert_eq!((found.lsn, &found.reply), (e.lsn, &e.reply));
        }
    }

    #[test]
    fn both_of_two_routing_keys_with_the_same_hash_are_remembered() {
        let (one, two) = colliding();
        let mut t = IdemTable::new(10, 1000);
        t.insert(IdemKey(1), &one, None, Lsn(1), b"first");
        t.insert(IdemKey(1), &two, None, Lsn(2), b"second");
        let first = t
            .get(IdemKey(1), &one, ANY_CALLER)
            .expect("the first is remembered");
        assert_eq!((first.lsn, &*first.reply), (Lsn(1), &b"first"[..]));
        let second = t
            .get(IdemKey(1), &two, ANY_CALLER)
            .expect("the second is remembered too");
        assert_eq!((second.lsn, &*second.reply), (Lsn(2), &b"second"[..]));
        assert_eq!((t.len(), t.bytes), (2, 8 + 5 + 8 + 6));
        consistent(&t);
    }

    #[test]
    fn an_entry_costs_no_more_memory_for_routing_keys_that_can_share_a_hash() {
        // What one entry holds apart from its routing key and reply: the
        // map's key and value, and the element of the queue of the oldest.
        // It was 128 bytes on a 64-bit target while of two routing keys with
        // the same hash only the first could be remembered.
        let per_entry = size_of::<(Scoped, Entry)>() + size_of::<(u64, Scoped)>();
        if cfg!(target_pointer_width = "64") {
            assert_eq!(per_entry, 128);
        }
        // An entry waiting behind another holds, besides its routing key and
        // reply, its element of `waiting`, of `names` and of the queue of the
        // oldest, and no copy of its routing key; a place where any wait
        // holds its line besides.
        let per_waiting =
            size_of::<(u64, Waiting)>() + size_of::<(u64, u64)>() + size_of::<(u64, Scoped)>();
        if cfg!(target_pointer_width = "64") {
            assert_eq!((per_waiting, size_of::<(Scoped, Line)>()), (192, 48));
        }
        // And nothing besides: of commands at places of their own, none takes
        // room meant for places held by more than one routing key, nor
        // compares more routing keys than one per lookup that finds one.
        let mut t = IdemTable::new(1 << 12, 1 << 20);
        let compared = || COMPARED.with(Cell::get);
        let start = compared();
        for i in 0..1000u64 {
            t.insert(IdemKey(u128::from(i % 10)), &key(i), None, Lsn(i), b"r");
        }
        assert_eq!((t.len(), compared() - start), (1000, 0));
        for i in 0..1000u64 {
            assert!(
                t.get(IdemKey(u128::from(i % 10)), &key(i), ANY_CALLER)
                    .is_some()
            );
            assert!(
                t.get(IdemKey(u128::from(i % 10)), &key(i + 1000), ANY_CALLER)
                    .is_none()
            );
        }
        assert_eq!(compared() - start, 1000);
        for i in 0..1000u64 {
            t.insert(IdemKey(u128::from(i % 10)), &key(i), None, Lsn(i), b"again");
        }
        assert_eq!(compared() - start, 2000);
        for i in 1000..6000u64 {
            t.insert(IdemKey(u128::from(i % 10)), &key(i), None, Lsn(i), b"r");
        }
        assert_eq!(t.len(), 1 << 12);
        assert_eq!(
            t.room_for_shared_places(),
            0,
            "commands at places of their own took room for shared places"
        );
    }

    /// Files every routing key at one place for its idempotency key, as
    /// routing keys built to have one hash are.
    fn one_place(_: &[u8]) -> u64 {
        7
    }

    /// The routing key numbered `i`.
    fn key(i: u64) -> [u8; 8] {
        i.to_le_bytes()
    }

    #[test]
    fn many_routing_keys_at_one_place_are_all_remembered_each_with_its_own_reply() {
        let mut t = IdemTable::with_hash(1000, 1 << 20, one_place);
        for i in 0..1000u64 {
            t.insert(IdemKey(1), &key(i), None, Lsn(i), &key(i + 1));
        }
        assert_eq!(t.len(), 1000);
        for i in 0..1000u64 {
            let e = t
                .get(IdemKey(1), &key(i), ANY_CALLER)
                .expect("every one is remembered");
            assert_eq!((e.lsn, &*e.reply), (Lsn(i), &key(i + 1)[..]));
        }
        assert!(t.get(IdemKey(1), &key(1000), ANY_CALLER).is_none());
        assert!(t.get(IdemKey(2), &key(0), ANY_CALLER).is_none());
        consistent(&t);
    }

    #[test]
    fn when_the_entry_holding_a_place_goes_the_oldest_waiting_there_takes_it() {
        let mut t = IdemTable::with_hash(5, 1 << 20, one_place);
        for i in 0..5u64 {
            t.insert(IdemKey(1), &key(i), None, Lsn(i), b"r");
        }
        consistent(&t);
        for i in 0..5u64 {
            // A command elsewhere makes the table forget its oldest entry,
            // which holds the place.
            t.insert(IdemKey(2 + u128::from(i)), b"", None, Lsn(10 + i), b"r");
            assert!(t.get(IdemKey(1), &key(i), ANY_CALLER).is_none());
            for j in i + 1..5 {
                assert!(
                    t.get(IdemKey(1), &key(j), ANY_CALLER).is_some(),
                    "{j} after {i}"
                );
            }
            consistent(&t);
        }
        assert_eq!(t.len(), 5);
    }

    #[test]
    fn an_entry_waiting_between_others_goes_alone() {
        let lsns = |t: &IdemTable| t.entries().map(|(_, e)| e.lsn.0).collect::<Vec<_>>();
        let mut t = IdemTable::with_hash(10, 1000, one_place);
        for i in 0..5u64 {
            t.insert(IdemKey(1), &key(i), None, Lsn(i), b"r");
        }
        // Recorded again, the one in the middle is the newest.
        t.insert(IdemKey(1), &key(2), None, Lsn(5), b"again");
        assert_eq!(lsns(&t), vec![0, 1, 3, 4, 5]);
        assert_eq!(
            &*t.get(IdemKey(1), &key(2), ANY_CALLER).unwrap().reply,
            b"again"
        );
        consistent(&t);
        // A new reply that cannot fit takes away the one in the middle, and
        // nothing else.
        t.insert(IdemKey(1), &key(3), None, Lsn(6), &[0; 1000]);
        assert!(t.get(IdemKey(1), &key(3), ANY_CALLER).is_none());
        assert_eq!(lsns(&t), vec![0, 1, 4, 5]);
        consistent(&t);
        // The one holding the place, recorded again, is the newest, and the
        // oldest of those waiting holds the place.
        t.insert(IdemKey(1), &key(0), None, Lsn(7), b"later");
        assert_eq!(lsns(&t), vec![1, 4, 5, 7]);
        consistent(&t);
        // They are forgotten in that order: with the table full, each command
        // elsewhere makes it forget the oldest.
        for j in 0..6 {
            t.insert(IdemKey(100 + j), b"", None, Lsn(100), b"r");
        }
        let mut left = vec![1, 4, 5, 7];
        while !left.is_empty() {
            assert_eq!(lsns(&t)[..left.len()], left[..]);
            t.insert(IdemKey(200 + left.len() as u128), b"", None, Lsn(200), b"r");
            left.remove(0);
            assert_eq!(t.len(), 10);
            consistent(&t);
        }
        assert!((0..5).all(|i| t.get(IdemKey(1), &key(i), ANY_CALLER).is_none()));
    }

    #[test]
    fn with_every_waiting_entry_in_one_chain_each_is_found_and_goes_alone() {
        let lsns = |t: &IdemTable| t.entries().map(|(_, e)| e.lsn.0).collect::<Vec<_>>();
        // Two places, each held by one entry, and the eight waiting behind
        // them found through one chain, the newest first.
        let mut t = IdemTable::with_hashes(10, 1000, one_place, one_chain);
        for i in 0..5u64 {
            t.insert(IdemKey(1), &key(i), None, Lsn(i), b"r");
            t.insert(IdemKey(2), &key(i), None, Lsn(10 + i), b"s");
        }
        for i in 0..5u64 {
            assert_eq!(
                t.get(IdemKey(1), &key(i), ANY_CALLER).map(|e| e.lsn),
                Some(Lsn(i))
            );
            assert_eq!(
                t.get(IdemKey(2), &key(i), ANY_CALLER).map(|e| e.lsn),
                Some(Lsn(10 + i))
            );
        }
        assert!(t.get(IdemKey(1), &key(5), ANY_CALLER).is_none());
        assert!(t.get(IdemKey(3), &key(1), ANY_CALLER).is_none());
        consistent(&t);
        // Recorded again, one from the middle of the chain is the newest.
        t.insert(IdemKey(1), &key(2), None, Lsn(20), b"again");
        assert_eq!(lsns(&t), vec![0, 10, 1, 11, 12, 3, 13, 4, 14, 20]);
        consistent(&t);
        // The newest, at the head of the chain, goes for a reply that cannot
        // fit.
        t.insert(IdemKey(1), &key(2), None, Lsn(21), &[0; 1000]);
        assert!(t.get(IdemKey(1), &key(2), ANY_CALLER).is_none());
        assert_eq!(lsns(&t), vec![0, 10, 1, 11, 12, 3, 13, 4, 14]);
        consistent(&t);
        // The oldest waiting, at the end of the chain, takes its place when
        // the one holding it is recorded again.
        t.insert(IdemKey(1), &key(0), None, Lsn(22), b"later");
        assert_eq!(lsns(&t), vec![10, 1, 11, 12, 3, 13, 4, 14, 22]);
        consistent(&t);
        // They are forgotten in that order, each alone.
        t.insert(IdemKey(100), b"", None, Lsn(100), b"f");
        let mut left = vec![10, 1, 11, 12, 3, 13, 4, 14, 22];
        while !left.is_empty() {
            assert_eq!(lsns(&t)[..left.len()], left[..]);
            t.insert(IdemKey(101 + left.len() as u128), b"", None, Lsn(100), b"f");
            left.remove(0);
            assert_eq!(t.len(), 10);
            consistent(&t);
        }
        assert!((0..5).all(|i| t.get(IdemKey(1), &key(i), ANY_CALLER).is_none()));
        assert!((0..5).all(|i| t.get(IdemKey(2), &key(i), ANY_CALLER).is_none()));
    }

    #[test]
    fn a_waiting_entry_counts_its_routing_key_and_reply_once_and_fits_where_a_holder_would() {
        let mut t = IdemTable::with_hash(10, 1000, one_place);
        t.insert(IdemKey(1), b"abc", None, Lsn(1), b"r");
        assert_eq!(t.bytes, 3 + 1);
        t.insert(IdemKey(1), b"de", None, Lsn(2), b"s");
        assert_eq!(t.bytes, 3 + 1 + 2 + 1);
        consistent(&t);
        // When the one holding the place goes, the one that waited holds it
        // and counts what it did.
        t.insert(IdemKey(1), b"abc", None, Lsn(3), &[0; 1000]);
        assert!(t.get(IdemKey(1), b"abc", ANY_CALLER).is_none());
        assert_eq!((t.len(), t.bytes), (1, 2 + 1));
        consistent(&t);

        // A command that fits is remembered whether it would hold its place
        // or wait: the oldest is forgotten to make room, as for any other.
        let mut t = IdemTable::with_hash(10, 20, one_place);
        t.insert(IdemKey(1), b"abcd", None, Lsn(1), b"rr");
        t.insert(IdemKey(1), b"efgh", None, Lsn(2), &[0; 13]);
        assert!(t.get(IdemKey(1), b"abcd", ANY_CALLER).is_none());
        assert_eq!(
            t.get(IdemKey(1), b"efgh", ANY_CALLER).map(|e| e.lsn),
            Some(Lsn(2))
        );
        assert_eq!((t.len(), t.bytes), (1, 4 + 13));
        consistent(&t);
    }

    /// Records command `i` of a fixed run: three idempotency keys, eleven
    /// routing keys each, all at one place per idempotency key, so commands
    /// are recorded again, wait behind others, cannot fit, and are forgotten
    /// by count and by bytes.
    fn record(t: &mut IdemTable, i: u64) {
        let len = (i * 7 % 40) as usize + if i.is_multiple_of(17) { 400 } else { 0 };
        t.insert(
            IdemKey(u128::from(i % 3)),
            &key(i % 11),
            None,
            Lsn(i),
            &vec![i as u8; len],
        );
    }

    #[test]
    fn a_table_restored_with_entries_waiting_goes_on_as_the_one_it_was_taken_from() {
        goes_on_as_restored(std::convert::identity);
    }

    #[test]
    fn a_restored_table_with_every_waiting_entry_in_one_chain_goes_on_as_the_one_taken() {
        goes_on_as_restored(one_chain);
    }

    /// Finds every entry waiting behind another through one chain, as
    /// entries whose hashes meet are found.
    fn one_chain(_: u64) -> u64 {
        9
    }

    /// Checks that a table restored from a snapshot, and one replayed from
    /// the start, go on as the table they are taken from, with snapshots
    /// taken after each twentieth of a fixed run of commands, and waiting
    /// entries found by what `names_hash` makes of their hash.
    fn goes_on_as_restored(names_hash: fn(u64) -> u64) {
        goes_on_as_restored_with(names_hash, record);
    }

    /// [`goes_on_as_restored`], with the commands of the run recorded by
    /// `record`.
    fn goes_on_as_restored_with(names_hash: fn(u64) -> u64, record: fn(&mut IdemTable, u64)) {
        let n = 300;
        for cut in (0..n).step_by(20) {
            let mut original = IdemTable::with_hashes(12, 400, one_place, names_hash);
            for i in 0..cut {
                record(&mut original, i);
            }
            consistent(&original);
            let mut copy = restored(&original);
            let mut replayed = IdemTable::with_hashes(12, 400, one_place, names_hash);
            for i in 0..n {
                if i >= cut {
                    record(&mut original, i);
                    record(&mut copy, i);
                }
                record(&mut replayed, i);
                if i >= cut {
                    assert_eq!(listed(&copy), listed(&original), "after {i}, from {cut}");
                    assert_eq!(listed(&replayed), listed(&original), "after {i}");
                    assert_eq!(
                        (copy.len(), copy.bytes, replayed.bytes),
                        (original.len(), original.bytes, original.bytes)
                    );
                }
            }
            consistent(&original);
        }
    }

    #[test]
    fn with_many_routing_keys_at_one_place_no_operation_compares_more_keys() {
        // The routing keys compared, on average, by an insert, a lookup that
        // finds, a lookup that does not, a command recorded again, and an
        // insert elsewhere that makes the table forget, with `n` at one place.
        fn per_operation(n: u64) -> [u64; 5] {
            let compared = || COMPARED.with(Cell::get);
            let mut t = IdemTable::with_hash(n as usize, usize::MAX, one_place);
            let mut counts = [compared(); 6];
            for i in 0..n {
                t.insert(IdemKey(1), &key(i), None, Lsn(i), b"r");
            }
            counts[1] = compared();
            for i in 0..n {
                assert!(t.get(IdemKey(1), &key(i), ANY_CALLER).is_some());
            }
            counts[2] = compared();
            for i in n..2 * n {
                assert!(t.get(IdemKey(1), &key(i), ANY_CALLER).is_none());
            }
            counts[3] = compared();
            for i in 0..n {
                t.insert(IdemKey(1), &key(i), None, Lsn(n + i), b"again");
            }
            counts[4] = compared();
            for i in 0..n {
                t.insert(IdemKey(2 + u128::from(i)), b"", None, Lsn(2 * n + i), b"r");
            }
            counts[5] = compared();
            assert!((0..n).all(|i| t.get(IdemKey(1), &key(i), ANY_CALLER).is_none()));
            std::array::from_fn(|op| (counts[op + 1] - counts[op]) / n)
        }
        let few = per_operation(4);
        let many = per_operation(2048);
        for (op, (few, many)) in few.into_iter().zip(many).enumerate() {
            assert!(
                many <= 4,
                "operation {op} compares {many} routing keys with 2048 at one place, {few} with 4"
            );
        }
    }

    #[test]
    fn of_two_routing_keys_with_the_same_hash_each_is_forgotten_in_its_turn() {
        let (one, two) = colliding();

        // By count, the older first: the other is still found, and goes in
        // its turn.
        let mut t = IdemTable::new(2, 1000);
        t.insert(IdemKey(1), &one, None, Lsn(1), b"a");
        t.insert(IdemKey(1), &two, None, Lsn(2), b"b");
        t.insert(IdemKey(2), b"x", None, Lsn(3), b"c");
        assert!(t.get(IdemKey(1), &one, ANY_CALLER).is_none());
        assert_eq!(&*t.get(IdemKey(1), &two, ANY_CALLER).unwrap().reply, b"b");
        consistent(&t);
        t.insert(IdemKey(3), b"y", None, Lsn(4), b"d");
        assert!(t.get(IdemKey(1), &two, ANY_CALLER).is_none());
        let keys: Vec<u128> = t.entries().map(|(k, _)| k.0).collect();
        assert_eq!(keys, vec![2, 3]);
        consistent(&t);

        // The first recorded again is the newer, so the second goes first.
        let mut t = IdemTable::new(2, 1000);
        t.insert(IdemKey(1), &one, None, Lsn(1), b"a");
        t.insert(IdemKey(1), &two, None, Lsn(2), b"b");
        t.insert(IdemKey(1), &one, None, Lsn(3), b"aa");
        assert_eq!((t.len(), t.bytes), (2, 8 + 2 + 8 + 1));
        assert_eq!(t.get(IdemKey(1), &one, ANY_CALLER).unwrap().lsn, Lsn(3));
        let lsns: Vec<Lsn> = t.entries().map(|(_, e)| e.lsn).collect();
        assert_eq!(lsns, vec![Lsn(2), Lsn(3)]);
        consistent(&t);
        t.insert(IdemKey(2), b"x", None, Lsn(4), b"c");
        assert!(t.get(IdemKey(1), &two, ANY_CALLER).is_none());
        assert_eq!(&*t.get(IdemKey(1), &one, ANY_CALLER).unwrap().reply, b"aa");
        consistent(&t);

        // By bytes.
        let mut t = IdemTable::new(10, 8 + 1 + 8 + 1 + 3);
        t.insert(IdemKey(1), &one, None, Lsn(1), b"a");
        t.insert(IdemKey(1), &two, None, Lsn(2), b"b");
        t.insert(IdemKey(2), b"", None, Lsn(3), b"cccc");
        assert!(t.get(IdemKey(1), &one, ANY_CALLER).is_none());
        assert_eq!(&*t.get(IdemKey(1), &two, ANY_CALLER).unwrap().reply, b"b");
        assert_eq!((t.len(), t.bytes), (2, 8 + 1 + 4));
        consistent(&t);

        // A new reply that cannot fit takes away the old one of its own
        // command only, whichever of the two it is.
        for (gone, kept) in [(&one, &two), (&two, &one)] {
            let mut t = IdemTable::new(10, 100);
            t.insert(IdemKey(1), &one, None, Lsn(1), b"a");
            t.insert(IdemKey(1), &two, None, Lsn(2), b"b");
            t.insert(IdemKey(1), gone, None, Lsn(3), &[0u8; 100]);
            assert!(
                t.get(IdemKey(1), gone, ANY_CALLER).is_none(),
                "no stale reply is left"
            );
            assert!(t.get(IdemKey(1), kept, ANY_CALLER).is_some());
            assert_eq!((t.len(), t.bytes), (1, 8 + 1));
            consistent(&t);
            t.insert(IdemKey(1), gone, None, Lsn(4), b"c");
            assert_eq!(&*t.get(IdemKey(1), gone, ANY_CALLER).unwrap().reply, b"c");
            assert!(t.get(IdemKey(1), kept, ANY_CALLER).is_some());
            let lsns: Vec<Lsn> = t.entries().map(|(_, e)| e.lsn).collect();
            assert_eq!(lsns.last(), Some(&Lsn(4)));
            assert_eq!(t.len(), 2);
            consistent(&t);
        }
    }

    #[test]
    fn a_log_that_decided_the_second_of_two_such_commands_again_replays_to_its_later_record() {
        // Before both could be remembered, a repeat of the second was
        // decided again and recorded. Replay takes the later record for it.
        let (one, two) = colliding();
        let mut t = IdemTable::new(10, 1000);
        t.insert(IdemKey(1), &one, None, Lsn(1), b"first");
        t.insert(IdemKey(1), &two, None, Lsn(2), b"second");
        t.insert(IdemKey(1), &two, None, Lsn(3), b"again");
        assert_eq!(t.len(), 2);
        let second = t.get(IdemKey(1), &two, ANY_CALLER).unwrap();
        assert_eq!((second.lsn, &*second.reply), (Lsn(3), &b"again"[..]));
        let lsns: Vec<Lsn> = t.entries().map(|(_, e)| e.lsn).collect();
        assert_eq!(lsns, vec![Lsn(1), Lsn(3)]);
        consistent(&t);
    }

    #[test]
    fn a_table_of_no_entries_remembers_nothing() {
        let mut t = IdemTable::new(0, 1000);
        t.insert(IdemKey(1), b"", None, Lsn(1), b"a");
        assert!(t.get(IdemKey(1), b"", ANY_CALLER).is_none());
    }

    /// Scopes as the engine makes them, of Alice and Bob of the tenant `t1`:
    /// the length of the tenant, the tenant, then the principal.
    const ALICE: &[u8] = b"\x02t1alice";
    const BOB: &[u8] = b"\x02t1bob";

    /// The scope the engine makes for a caller with neither a tenant nor a
    /// principal.
    const NOBODY: &[u8] = b"\x00";

    /// Two tables of ten entries and a thousand bytes: one that files by
    /// `hash64`, and one that files every routing key and every scope at one
    /// place for its idempotency key.
    fn both() -> [IdemTable; 2] {
        [
            IdemTable::new(10, 1000),
            IdemTable::with_hash(10, 1000, one_place),
        ]
    }

    #[test]
    fn two_scopes_that_share_a_hash_do_not_share_an_entry() {
        // Through the hook, which gives every scope one hash, and through
        // `hash64`, with two scopes that have one hash.
        let (one, two) = colliding();
        let cases = [
            (IdemTable::with_hash(10, 1000, one_place), ALICE, BOB),
            (IdemTable::new(10, 1000), &one[..], &two[..]),
        ];
        for (mut t, a, b) in cases {
            assert_eq!(
                t.place(IdemKey(1), b"acct", Some(a)),
                t.place(IdemKey(1), b"acct", Some(b))
            );
            t.insert(IdemKey(1), b"acct", Some(a), Lsn(1), b"first");
            assert!(t.get(IdemKey(1), b"acct", b).is_none());
            // The second is remembered beside the first, and each keeps its
            // own reply.
            t.insert(IdemKey(1), b"acct", Some(b), Lsn(2), b"second");
            assert_eq!(&*t.get(IdemKey(1), b"acct", a).unwrap().reply, b"first");
            assert_eq!(&*t.get(IdemKey(1), b"acct", b).unwrap().reply, b"second");
            assert_eq!((t.len(), t.bytes), (2, 4 + a.len() + 5 + 4 + b.len() + 6));
            consistent(&t);
            // Each goes alone.
            t.insert(IdemKey(1), b"acct", Some(a), Lsn(3), &[0; 1000]);
            assert!(t.get(IdemKey(1), b"acct", a).is_none());
            assert_eq!(t.get(IdemKey(1), b"acct", b).map(|e| e.lsn), Some(Lsn(2)));
            consistent(&t);
        }
    }

    #[test]
    fn a_caller_of_another_scope_is_not_answered() {
        for mut t in both() {
            t.insert(IdemKey(1), b"acct", Some(ALICE), Lsn(1), b"5");
            let others: [&[u8]; 8] = [
                BOB,
                NOBODY,
                b"",
                b"\x02t2alice",
                b"\x00alice",
                b"\x02t1alic",
                b"\x02t1alicee",
                b"\x03t1alice",
            ];
            for other in others {
                assert!(t.get(IdemKey(1), b"acct", other).is_none(), "{other:?}");
            }
            let found = t.get(IdemKey(1), b"acct", ALICE).map(|e| e.lsn);
            assert_eq!(found, Some(Lsn(1)));
            assert!(t.get(IdemKey(2), b"acct", ALICE).is_none());
            assert!(t.get(IdemKey(1), b"acct2", ALICE).is_none());
            consistent(&t);
        }
    }

    #[test]
    fn the_empty_scope_never_answers_a_named_one_nor_a_named_one_the_empty() {
        let pairs: [(&[u8], &[u8]); 6] = [
            (b"", ALICE),
            (ALICE, b""),
            (b"", NOBODY),
            (NOBODY, b""),
            (NOBODY, ALICE),
            (ALICE, NOBODY),
        ];
        for (kept, asked) in pairs {
            for mut t in both() {
                t.insert(IdemKey(1), b"acct", Some(kept), Lsn(1), b"r");
                assert!(
                    t.get(IdemKey(1), b"acct", asked).is_none(),
                    "{kept:?} answers {asked:?}"
                );
                assert!(t.get(IdemKey(1), b"acct", kept).is_some());
                consistent(&t);
            }
        }
    }

    #[test]
    fn a_scope_and_a_routing_key_that_run_together_alike_are_another_command() {
        // The scope `a` with the routing key `cct`, and the empty scope with
        // the routing key `acct`: one run of bytes, two commands.
        for mut t in both() {
            t.insert(IdemKey(1), b"cct", Some(b"a"), Lsn(1), b"r");
            assert!(t.get(IdemKey(1), b"acct", b"").is_none());
            t.insert(IdemKey(1), b"acct", Some(b""), Lsn(2), b"s");
            assert_eq!(t.get(IdemKey(1), b"cct", b"a").map(|e| e.lsn), Some(Lsn(1)));
            assert_eq!(t.get(IdemKey(1), b"acct", b"").map(|e| e.lsn), Some(Lsn(2)));
            assert_eq!(t.len(), 2);
            consistent(&t);
        }
    }

    #[test]
    fn a_legacy_entry_answers_every_caller() {
        for mut t in both() {
            t.insert(IdemKey(1), b"acct", None, Lsn(1), b"5");
            let callers: [&[u8]; 4] = [ALICE, BOB, NOBODY, b""];
            for caller in callers {
                let found = t.get(IdemKey(1), b"acct", caller).map(|e| e.lsn);
                assert_eq!(found, Some(Lsn(1)), "{caller:?}");
            }
            // For its own idempotency key and routing key only.
            assert!(t.get(IdemKey(2), b"acct", ALICE).is_none());
            assert!(t.get(IdemKey(1), b"acct2", ALICE).is_none());
            // It counts what an entry counted before scopes.
            assert_eq!((t.len(), t.bytes), (1, 4 + 1));
            consistent(&t);
        }
    }

    #[test]
    fn a_callers_own_entry_answers_it_before_a_legacy_one_and_each_is_replaced_alone() {
        for mut t in both() {
            t.insert(IdemKey(1), b"acct", None, Lsn(1), b"old");
            t.insert(IdemKey(1), b"acct", Some(ALICE), Lsn(2), b"alice");
            assert_eq!(t.len(), 2);
            assert_eq!(&*t.get(IdemKey(1), b"acct", ALICE).unwrap().reply, b"alice");
            assert_eq!(&*t.get(IdemKey(1), b"acct", BOB).unwrap().reply, b"old");
            consistent(&t);
            // The legacy one recorded again takes the place of the legacy
            // one only.
            t.insert(IdemKey(1), b"acct", None, Lsn(3), b"newer");
            assert_eq!(t.len(), 2);
            assert_eq!(&*t.get(IdemKey(1), b"acct", ALICE).unwrap().reply, b"alice");
            assert_eq!(&*t.get(IdemKey(1), b"acct", BOB).unwrap().reply, b"newer");
            consistent(&t);
            // A reply that cannot fit takes away its own command's entry
            // only, and the caller is answered by the legacy one again.
            t.insert(IdemKey(1), b"acct", Some(ALICE), Lsn(4), &[0; 1000]);
            assert_eq!(t.len(), 1);
            assert_eq!(&*t.get(IdemKey(1), b"acct", ALICE).unwrap().reply, b"newer");
            consistent(&t);
        }
    }

    #[test]
    fn a_scope_counts_against_the_byte_limit() {
        let mut t = IdemTable::new(100, 25);
        t.insert(IdemKey(1), b"acct", Some(ALICE), Lsn(1), b"r");
        assert_eq!(t.bytes, 4 + 8 + 1);
        // Twenty-five bytes fit, and the older entry is forgotten for them.
        t.insert(IdemKey(2), b"acct", Some(ALICE), Lsn(2), &[0; 13]);
        assert!(t.get(IdemKey(1), b"acct", ALICE).is_none());
        assert_eq!((t.len(), t.bytes), (1, 25));
        // Twenty-six cannot.
        t.insert(IdemKey(3), b"acct", Some(ALICE), Lsn(3), &[0; 14]);
        assert!(t.get(IdemKey(3), b"acct", ALICE).is_none());
        assert_eq!((t.len(), t.bytes), (1, 25));
        consistent(&t);
    }

    #[test]
    fn scoped_entries_at_places_of_their_own_cost_what_legacy_ones_do() {
        // No room meant for shared places, one comparison for a lookup that
        // finds, and none for one that finds nothing at the place it looks.
        let mut t = IdemTable::new(1 << 12, 1 << 20);
        let compared = || COMPARED.with(Cell::get);
        let start = compared();
        let idem = |i: u64| IdemKey(u128::from(i % 10));
        for i in 0..1000u64 {
            t.insert(idem(i), &key(i), Some(ALICE), Lsn(i), b"r");
        }
        assert_eq!((t.len(), compared() - start), (1000, 0));
        for i in 0..1000u64 {
            assert!(t.get(idem(i), &key(i), ALICE).is_some());
            assert!(t.get(idem(i), &key(i + 1000), ALICE).is_none());
            assert!(t.get(idem(i), &key(i), BOB).is_none());
        }
        assert_eq!(compared() - start, 1000);
        assert_eq!(t.room_for_shared_places(), 0);
        // With a legacy entry in the table, a lookup that does not find its
        // caller's own entry looks at the place of legacy ones too.
        t.insert(IdemKey(99), b"", None, Lsn(1000), b"r");
        let start = compared();
        for i in 0..1000u64 {
            assert!(t.get(idem(i), &key(i), ALICE).is_some());
            assert!(t.get(idem(i), &key(i), BOB).is_none());
        }
        assert_eq!(compared() - start, 1000);
        consistent(&t);
    }

    #[test]
    fn with_no_entry_for_one_scope_a_caller_whose_scope_is_not_taken_is_answered_alike() {
        // The engine with scopes off takes no caller's scope while the table
        // holds no entry for one; each lookup then answers as it would with
        // the caller's scope, whatever the caller.
        for mut t in both() {
            for i in 0..30u64 {
                let idem = IdemKey(u128::from(i % 3));
                t.insert(idem, &key(i % 7), None, Lsn(i), &[i as u8; 30]);
            }
            assert_eq!(t.scoped(), 0);
            let callers: [&[u8]; 4] = [ALICE, BOB, NOBODY, b""];
            let mut found = 0;
            for idem in 0..4u128 {
                for routing in 0..8u64 {
                    let (k, r) = (IdemKey(idem), key(routing));
                    let bare = t
                        .get_at(t.place(k, &r, None), &r, None, Lsn::ZERO)
                        .map(|e| e.lsn);
                    found += usize::from(bare.is_some());
                    for caller in callers {
                        assert_eq!(t.get(k, &r, caller).map(|e| e.lsn), bare);
                    }
                }
            }
            assert_eq!(found, t.len());
            // The first entry for one scope is counted, and is no longer once
            // it is forgotten.
            t.insert(IdemKey(1), &key(1), Some(ALICE), Lsn(30), b"r");
            assert_eq!(t.scoped(), 1);
            t.insert(IdemKey(1), &key(1), Some(ALICE), Lsn(31), &[0; 1000]);
            assert_eq!(t.scoped(), 0);
            consistent(&t);
        }
    }

    /// Records command `i` of a fixed run as [`record`] does, by callers of
    /// four scopes in turn, one of them any caller's.
    fn record_scoped(t: &mut IdemTable, i: u64) {
        let len = (i * 7 % 40) as usize + if i.is_multiple_of(17) { 400 } else { 0 };
        let scopes: [Option<&[u8]>; 4] = [None, Some(b""), Some(ALICE), Some(BOB)];
        t.insert(
            IdemKey(u128::from(i % 3)),
            &key(i % 11),
            scopes[(i % 4) as usize],
            Lsn(i),
            &vec![i as u8; len],
        );
    }

    #[test]
    fn a_restored_table_of_scoped_and_legacy_entries_goes_on_as_the_one_it_was_taken_from() {
        goes_on_as_restored_with(std::convert::identity, record_scoped);
        goes_on_as_restored_with(one_chain, record_scoped);
    }

    fn zero_place(_: &[u8]) -> u64 {
        EVERY_CALLER
    }

    #[test]
    fn legacy_entries_age_out_without_disturbing_scoped_entries() {
        for mut t in both() {
            t.set_legacy_max_records(Some(3), Lsn(0));
            // A scoped entry older than the legacy entry must survive age-out.
            t.insert(IdemKey(1), b"acct", Some(ALICE), Lsn(1), b"alice");
            t.insert(IdemKey(1), b"acct", None, Lsn(2), b"legacy");
            t.insert(IdemKey(2), b"acct", None, Lsn(3), b"legacy-2");
            assert_eq!((t.len(), t.legacy), (3, 2));

            // Before age 3: legacy entries still answer any caller.
            t.evict_legacy(Lsn(4));
            assert_eq!(t.legacy, 2);
            assert_eq!(
                t.get_at_lsn(IdemKey(1), b"acct", BOB, Lsn(4))
                    .map(|e| e.lsn),
                Some(Lsn(2))
            );
            // Lookup guard also filters an expired legacy entry even prior to a sweep.
            assert!(t.get_at_lsn(IdemKey(1), b"acct", BOB, Lsn(5)).is_none());
            // Alice still sees her own scoped entry.
            assert_eq!(
                t.get_at_lsn(IdemKey(1), b"acct", ALICE, Lsn(5))
                    .map(|e| e.lsn),
                Some(Lsn(1))
            );

            // At Lsn(5): entry at Lsn(2) reaches age 3 and is evicted; Lsn(3) remains.
            t.evict_legacy(Lsn(5));
            assert_eq!((t.len(), t.legacy), (2, 1));
            assert!(t.get_at_lsn(IdemKey(1), b"acct", BOB, Lsn(5)).is_none());
            assert_eq!(
                t.get_at_lsn(IdemKey(2), b"acct", BOB, Lsn(5))
                    .map(|e| e.lsn),
                Some(Lsn(3))
            );
            consistent(&t);

            // At Lsn(6): Lsn(3) expires too; legacy queue clears and Alice stays.
            t.evict_legacy(Lsn(6));
            assert_eq!((t.len(), t.legacy), (1, 0));
            assert_eq!(
                t.get_at_lsn(IdemKey(1), b"acct", ALICE, Lsn(6))
                    .map(|e| e.lsn),
                Some(Lsn(1))
            );
            assert!(t.get_at_lsn(IdemKey(2), b"acct", BOB, Lsn(6)).is_none());
            consistent(&t);
        }
    }

    #[test]
    fn legacy_age_out_zero_expires_immediately_and_rejects_new_legacy_entries() {
        for mut t in both() {
            t.insert(IdemKey(1), b"acct", None, Lsn(5), b"old");
            t.insert(IdemKey(1), b"acct", Some(ALICE), Lsn(6), b"alice");
            t.set_legacy_max_records(Some(0), Lsn(6));
            assert_eq!((t.len(), t.legacy), (1, 0));
            assert!(t.get_at_lsn(IdemKey(1), b"acct", BOB, Lsn(6)).is_none());
            assert_eq!(
                t.get_at_lsn(IdemKey(1), b"acct", ALICE, Lsn(6))
                    .map(|e| e.lsn),
                Some(Lsn(6))
            );
            t.insert(IdemKey(2), b"acct", None, Lsn(7), b"ignored");
            assert_eq!((t.len(), t.legacy), (1, 0));
            assert!(t.get_at_lsn(IdemKey(2), b"acct", BOB, Lsn(7)).is_none());
            consistent(&t);
        }
    }

    #[test]
    fn legacy_age_out_handles_out_of_order_lsns_overflow_and_zero_scope_hash_collision() {
        let mut t = IdemTable::with_hash(16, 4096, zero_place);
        // Legacy entry shares place (EVERY_CALLER = 0) with a scoped entry waiting behind it.
        t.insert(IdemKey(1), b"acct", None, Lsn(10), b"old");
        t.insert(IdemKey(1), b"acct", Some(ALICE), Lsn(11), b"alice");
        // Out-of-order and near-max LSNs as a snapshot restore can provide.
        t.insert(IdemKey(2), b"acct", None, Lsn(3), b"earliest");
        t.insert(IdemKey(3), b"acct", None, Lsn(u64::MAX - 1), b"future");
        t.set_legacy_max_records(Some(5), Lsn(12));
        // Lsn(3) is expired (12 - 3 = 9 >= 5); Lsn(10) (age 2) and future Lsn stay.
        assert!(t.get_at_lsn(IdemKey(2), b"acct", BOB, Lsn(12)).is_none());
        assert_eq!(
            t.get_at_lsn(IdemKey(1), b"acct", BOB, Lsn(12))
                .map(|e| e.lsn),
            Some(Lsn(10))
        );
        assert_eq!(
            t.get_at_lsn(IdemKey(3), b"acct", BOB, Lsn(12))
                .map(|e| e.lsn),
            Some(Lsn(u64::MAX - 1))
        );
        consistent(&t);

        // At Lsn(15), Lsn(10) expires and Alice's waiting scoped entry takes the place.
        t.evict_legacy(Lsn(15));
        assert!(t.get_at_lsn(IdemKey(1), b"acct", BOB, Lsn(15)).is_none());
        assert_eq!(
            t.get_at_lsn(IdemKey(1), b"acct", ALICE, Lsn(15))
                .map(|e| e.lsn),
            Some(Lsn(11))
        );
        assert_eq!(
            t.get_at_lsn(IdemKey(3), b"acct", BOB, Lsn(u64::MAX))
                .map(|e| e.lsn),
            Some(Lsn(u64::MAX - 1))
        );
        consistent(&t);

        // Turning tracking off drops the queue without forgetting live entries.
        t.set_legacy_max_records(None, Lsn(15));
        assert_eq!(t.legacy, 1);
        assert_eq!(t.legacy_order.capacity(), 0);
        consistent(&t);
    }

    #[test]
    fn legacy_age_out_bounds_queue_on_overwrites_and_allocates_nothing_for_scoped_tables() {
        let mut scoped_only = IdemTable::new(1024, 1 << 20);
        scoped_only.set_legacy_max_records(Some(10), Lsn(0));
        let compared = || COMPARED.with(Cell::get);
        let start = compared();
        for i in 1..=200u64 {
            scoped_only.evict_legacy(Lsn(i));
            scoped_only.insert(IdemKey(u128::from(i)), b"acct", Some(ALICE), Lsn(i), b"r");
        }
        assert_eq!(scoped_only.legacy_order.capacity(), 0);
        assert_eq!(compared() - start, 0);
        for i in 1..=200u64 {
            assert!(
                scoped_only
                    .get_at_lsn(IdemKey(u128::from(i)), b"acct", ALICE, Lsn(200))
                    .is_some()
            );
            assert!(
                scoped_only
                    .get_at_lsn(IdemKey(u128::from(i)), b"acct", BOB, Lsn(200))
                    .is_none()
            );
        }
        assert_eq!(compared() - start, 200);
        consistent(&scoped_only);

        let mut overwritten = IdemTable::new(16, 4096);
        overwritten.set_legacy_max_records(Some(50), Lsn(0));
        for i in 1..=500u64 {
            overwritten.evict_legacy(Lsn(i));
            overwritten.insert(IdemKey(7), b"acct", None, Lsn(i), b"r");
        }
        assert_eq!((overwritten.len(), overwritten.legacy), (1, 1));
        assert!(
            overwritten.legacy_order.len() <= 2 * overwritten.legacy + 64,
            "legacy queue grew to {}",
            overwritten.legacy_order.len()
        );
        assert_eq!(
            overwritten
                .get_at_lsn(IdemKey(7), b"acct", BOB, Lsn(500))
                .map(|e| e.lsn),
            Some(Lsn(500))
        );
        overwritten.evict_legacy(Lsn(550));
        assert_eq!((overwritten.len(), overwritten.legacy), (0, 0));
        consistent(&overwritten);
    }
}
