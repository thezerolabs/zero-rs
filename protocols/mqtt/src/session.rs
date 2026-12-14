//! Sessions kept by caller and client identifier, shared by the
//! connections of one server.
//!
//! A session is the subscriptions of a client that connected with the
//! clean-session flag off, each with the position its pushes resume after.
//! The log is what holds the messages: a session holds only where the
//! client got to in it. A connection claims its client's session when it
//! connects, and lets go of it when it ends.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, DefaultHasher, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

use bytes::{BufMut, Bytes, BytesMut};
use zr_core::{Nanos, Position};
use zr_gateway::carrier::Judged;
use zr_gateway::{Budget, Charge};

/// What a kept session is counted as holding beside the bytes of its name.
const SESSION_BYTES: usize = 128;

/// What each subscription of a kept session is counted as holding beside
/// the bytes of its key. A connection whose session is not kept counts its
/// subscriptions the same way.
pub(crate) const SUBSCRIPTION_BYTES: usize = 64;

/// The bytes of the digest that stands for the caller at the front of a
/// session's name.
const CALLER_BYTES: usize = 16;

/// One day, in nanoseconds.
const DAY: Nanos = 24 * 60 * 60 * 1_000_000_000;

/// The most kept sessions that one sweep from a connection's drive ends.
pub(crate) const SWEEP_MOST: usize = 32;

/// Who a session belongs to: a keyed digest of the principal and tenant the
/// gateway's checks established for its client, or, where they established
/// no principal, of the tenant they gave, if any, and the password the
/// client presented.
type Caller = [u8; CALLER_BYTES];

/// What the gateway made of the client that claims a session.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Judgement<'a> {
    /// Its credential has not been judged.
    Unjudged,
    /// Its credential was judged and accepted, and this is who the checks
    /// said the client is, if the gateway said.
    Accepted(Option<&'a Judged>),
}

/// The bounds of a table of kept sessions.
///
/// What a kept session is counted as holding is 128 bytes, 16 for the
/// caller it belongs to, the bytes of its client identifier, and 64 for
/// each subscription beside the bytes of its key. It is charged to the
/// server's memory budget from the moment the session is kept until it
/// ends, and counted against the bounds below.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionLimits {
    /// The most sessions kept at once. Zero keeps none: every client is
    /// then told no session is present.
    pub max_kept: usize,
    /// The most bytes the kept sessions may be counted as holding,
    /// together.
    pub max_bytes: usize,
    /// The most sessions one caller may have kept at once. A caller is the
    /// principal the gateway's checks established for the client at
    /// CONNECT, within its tenant: the passwords of one principal are one
    /// caller, and a client the checks know by its connection, as by a
    /// certificate, is a caller of its own. Where the checks establish no
    /// principal, or the gateway does not say, the caller is the password
    /// the client presented, within the tenant the checks gave, if they
    /// gave one: each password is a caller of its own in each tenant, and
    /// every such client of one tenant, or of none, without a password is
    /// the same caller. Where the checks accept any password and establish
    /// no principal, only `max_kept` and `max_bytes` bound a flood of kept
    /// sessions.
    pub max_kept_per_caller: usize,
    /// The most bytes one caller's kept sessions may be counted as holding.
    pub max_bytes_per_caller: usize,
    /// The longest client identifier a kept session may have, in bytes.
    /// MQTT 3.1.1 has a server take 1 to 23; a longer one is answered with
    /// return code 2. A session that lasts as long as its connection may
    /// have any, up to the 65,535 bytes the protocol allows; its name is
    /// charged to the server's memory budget, with the connection's other
    /// holdings, for as long as the connection lives.
    pub max_client_id: usize,
    /// How long a kept session that no connection holds lasts before it is
    /// ended. It is ended at the next drive of any MQTT connection whose
    /// settings share the table, or at the next CONNECT that names a
    /// session, whichever comes first, and is charged until then. One
    /// drive ends at most 32, the oldest first, and the next goes on. A
    /// drive that finds the table locked by another thread ends none and
    /// does not wait for it, so a session can outlive its time by the
    /// drives that found the lock taken. A CONNECT ends every session that
    /// is due, as many as `max_kept`, while it holds the lock. Where no
    /// MQTT connection is driven, none is ended: it stays counted in the
    /// table and charged to the memory budget until one is. Zero sets no
    /// bound.
    pub max_idle: Nanos,
}

impl Default for SessionLimits {
    /// 65,536 sessions and 64 MiB in all; 1,024 sessions and 4 MiB for one
    /// caller; client identifiers of up to 128 bytes; a day without a
    /// connection.
    fn default() -> SessionLimits {
        SessionLimits {
            max_kept: 65_536,
            max_bytes: 64 << 20,
            max_kept_per_caller: 1_024,
            max_bytes_per_caller: 4 << 20,
            max_client_id: 128,
            max_idle: DAY,
        }
    }
}

/// The sessions MQTT clients asked to have kept, by caller and client
/// identifier.
///
/// A handle: every clone of it is the same table, so every connection
/// whose [`MqttConfig`](crate::MqttConfig) was cloned from one value shares
/// one. A new table, made by [`Sessions::new`], [`Sessions::with_limits`]
/// or `MqttConfig::default()`, starts empty. Sessions are held in memory
/// only: a server that restarts has none, and tells each client so.
#[derive(Clone)]
pub struct Sessions {
    shared: Arc<Shared>,
}

struct Shared {
    limits: SessionLimits,
    /// The keys of the digest that stands for a caller: the table's own,
    /// drawn when it is made.
    keys: RandomState,
    table: Mutex<Table>,
    /// When the next kept session falls due to be ended, as the table last
    /// said under its lock, or `Nanos::MAX` when none will. It is read
    /// without the lock: when none is due, the sweep at the start of a
    /// drive takes no lock and costs one load of an atomic; the rest of the
    /// drive still locks the table for what its own connection does.
    next_sweep: AtomicU64,
    /// How often the table has been locked, or a lock of it tried, for
    /// tests that count it.
    #[cfg(test)]
    locks: std::sync::atomic::AtomicUsize,
}

impl Shared {
    /// Locks the table. Every lock of it is taken here or in `try_table`.
    fn table(&self) -> MutexGuard<'_, Table> {
        #[cfg(test)]
        self.locks.fetch_add(1, Ordering::Relaxed);
        lock(&self.table)
    }

    /// Locks the table if no other thread holds it, taking what it guards
    /// as it is if a thread that held it panicked, as `lock` does. None if
    /// another thread holds it.
    fn try_table(&self) -> Option<MutexGuard<'_, Table>> {
        #[cfg(test)]
        self.locks.fetch_add(1, Ordering::Relaxed);
        match self.table.try_lock() {
            Ok(table) => Some(table),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    /// Ends at most `most` of the kept sessions no connection has held for
    /// the bound's time by `now`, the oldest first, and notes when the next
    /// falls due.
    fn expire(&self, table: &mut Table, now: Nanos, most: usize) {
        table.expire(self.limits.max_idle, now, most);
        self.settle(table);
    }

    /// Notes when the next kept session of `table` falls due to be ended.
    /// Called, with the lock held, wherever the oldest idle session may
    /// have changed.
    fn settle(&self, table: &Table) {
        let due = table.next_due(self.limits.max_idle);
        self.next_sweep.store(due, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct Table {
    /// Every session a connection holds, and every session kept.
    entries: BTreeMap<Bytes, Entry>,
    /// The kept sessions no connection holds, by when they were let go of,
    /// and a number that sets apart two let go of at once.
    idle: BTreeMap<(Nanos, u64), Bytes>,
    /// What each caller has kept.
    callers: BTreeMap<Caller, Share>,
    /// How many entries claimed by a client the gateway judged there are
    /// for each client identifier, whoever their caller. A client whose
    /// identifier is here is judged before it claims a session, since only
    /// the checks can say whether it is the caller of one of them.
    judged_ids: BTreeMap<Bytes, usize>,
    /// How many sessions are kept.
    kept: usize,
    /// The bytes the kept sessions are counted as holding.
    bytes: usize,
    /// Counts claims and departures, so that each has a number of its own.
    serial: u64,
}

/// What one caller has kept.
#[derive(Clone, Copy, Default)]
struct Share {
    kept: usize,
    bytes: usize,
}

impl Table {
    /// Whether `caller`, and the table, have room for `sessions` more kept
    /// sessions and `bytes` more bytes.
    fn room(&self, limits: &SessionLimits, caller: &Caller, sessions: usize, bytes: usize) -> bool {
        let share = self.callers.get(caller).copied().unwrap_or_default();
        self.kept.saturating_add(sessions) <= limits.max_kept
            && share.kept.saturating_add(sessions) <= limits.max_kept_per_caller
            && self.bytes.saturating_add(bytes) <= limits.max_bytes
            && share.bytes.saturating_add(bytes) <= limits.max_bytes_per_caller
    }

    /// Counts `sessions` more kept sessions and `bytes` more bytes for
    /// `caller`.
    fn add(&mut self, caller: &Caller, sessions: usize, bytes: usize) {
        self.kept += sessions;
        self.bytes += bytes;
        let share = self.callers.entry(*caller).or_default();
        share.kept += sessions;
        share.bytes += bytes;
    }

    /// Counts `sessions` fewer kept sessions and `bytes` fewer bytes for
    /// `caller`.
    fn remove(&mut self, caller: &Caller, sessions: usize, bytes: usize) {
        self.kept = self.kept.saturating_sub(sessions);
        self.bytes = self.bytes.saturating_sub(bytes);
        if let Some(share) = self.callers.get_mut(caller) {
            share.kept = share.kept.saturating_sub(sessions);
            share.bytes = share.bytes.saturating_sub(bytes);
            if share.kept == 0 && share.bytes == 0 {
                self.callers.remove(caller);
            }
        }
    }

    /// Counts an entry claimed by a client the gateway judged, under `name`.
    fn judged(&mut self, name: &Bytes) {
        *self
            .judged_ids
            .entry(name.slice(CALLER_BYTES..))
            .or_default() += 1;
    }

    /// Takes the entry `name` out of the table, and out of the count of its
    /// client identifier.
    fn forget(&mut self, name: &[u8]) -> Option<Entry> {
        let entry = self.entries.remove(name)?;
        if entry.judged {
            let id = &name[CALLER_BYTES..];
            if let Some(count) = self.judged_ids.get_mut(id) {
                *count -= 1;
                if *count == 0 {
                    self.judged_ids.remove(id);
                }
            }
        }
        Some(entry)
    }

    /// When the oldest kept session no connection holds falls due to be
    /// ended: never when `max_idle` sets no bound or none is idle.
    fn next_due(&self, max_idle: Nanos) -> Nanos {
        match self.idle.first_key_value() {
            Some(((since, _), _)) if max_idle > 0 => since.saturating_add(max_idle),
            _ => Nanos::MAX,
        }
    }

    /// Ends at most `most` of the kept sessions no connection has held for
    /// `max_idle` by `now`, the oldest first. What they held is given back
    /// as they go.
    fn expire(&mut self, max_idle: Nanos, now: Nanos, most: usize) {
        if max_idle == 0 {
            return;
        }
        for _ in 0..most {
            let Some(oldest) = self.idle.first_entry() else {
                return;
            };
            let (since, _) = *oldest.key();
            if now.saturating_sub(since) < max_idle {
                return;
            }
            let name = oldest.remove();
            if let Some(entry) = self.forget(&name) {
                let mut state = lock(&entry.state);
                if state.kept {
                    let bytes = state.charge.bytes();
                    self.remove(&caller_of(&name), 1, bytes);
                }
                state.clear();
            }
        }
    }
}

struct Entry {
    /// The claim that holds the session, if one does.
    holder: Option<u64>,
    /// Whether a client the gateway judged has claimed it. One nobody
    /// judged lasts as long as its connection, and is named by its
    /// password.
    judged: bool,
    /// Tells the holder that a newer connection has taken over.
    taken: Arc<AtomicBool>,
    /// When the session was let go of: its place in `Table::idle`, while no
    /// claim holds it.
    idle_since: (Nanos, u64),
    state: Arc<Mutex<State>>,
}

/// What a session holds.
struct State {
    /// The claim that may change it.
    holder: u64,
    /// Whether it outlives its connection.
    kept: bool,
    /// The bytes of its name: the caller and the client identifier.
    name_bytes: usize,
    subscriptions: BTreeMap<Bytes, Kept>,
    /// The memory the kept session is counted as holding, charged to the
    /// server's budget: nothing while it is not kept.
    charge: Charge,
}

impl State {
    /// What the session is counted as holding, kept.
    fn bytes(&self) -> usize {
        let subscriptions: usize = self
            .subscriptions
            .keys()
            .map(|key| key.len() + SUBSCRIPTION_BYTES)
            .sum();
        SESSION_BYTES + self.name_bytes + subscriptions
    }

    /// Forgets everything, stops being kept, and gives back what it held.
    fn clear(&mut self) {
        self.kept = false;
        self.subscriptions.clear();
        self.charge = Charge::new();
    }
}

/// A subscription of a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Kept {
    /// The QoS granted.
    pub(crate) granted: u8,
    /// Where its pushes resume: after this position. None for one at QoS
    /// 0, which takes what is published from the moment it is made again.
    pub(crate) after: Option<Position>,
}

/// A session as a connection finds it when it connects.
pub(crate) struct Claimed {
    pub(crate) claim: Claim,
    /// Whether a kept session was found: the CONNACK's session present.
    pub(crate) present: bool,
    /// The subscriptions to make again, by routing key.
    pub(crate) resume: Vec<(Bytes, Kept)>,
}

/// Why a session was not claimed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unclaimed {
    /// The claim would keep a session, or end or take over one there is or
    /// may be, and the client's credential has not been judged: it must
    /// be, and accepted, before the claim is made again.
    Unjudged,
    /// The client identifier is too long for a kept session.
    LongIdentifier,
    /// There is no room for one more kept session: in the table, in the
    /// caller's share of it, or in the memory budget.
    NoRoom,
}

impl Sessions {
    /// A table that keeps at most `max_kept` sessions, with the other
    /// bounds as [`SessionLimits::default`] has them.
    pub fn new(max_kept: usize) -> Sessions {
        Sessions::with_limits(SessionLimits {
            max_kept,
            ..SessionLimits::default()
        })
    }

    /// A table with the bounds `limits`. A client that asks for a session
    /// to be kept when the table, or its caller's share of it, has no room
    /// for one more is answered with CONNACK return code 3; no other
    /// session is ended to make room.
    pub fn with_limits(limits: SessionLimits) -> Sessions {
        Sessions {
            shared: Arc::new(Shared {
                limits,
                keys: RandomState::new(),
                table: Mutex::new(Table::default()),
                next_sweep: AtomicU64::new(Nanos::MAX),
                #[cfg(test)]
                locks: std::sync::atomic::AtomicUsize::new(0),
            }),
        }
    }

    /// How often the table has been locked since it was made.
    #[cfg(test)]
    pub(crate) fn locks(&self) -> usize {
        self.shared.locks.load(Ordering::Relaxed)
    }

    /// The bounds of the table.
    pub fn limits(&self) -> &SessionLimits {
        &self.shared.limits
    }

    /// The most sessions kept at once.
    pub fn max_kept(&self) -> usize {
        self.shared.limits.max_kept
    }

    /// How many sessions are kept now, held by a connection or not.
    pub fn kept(&self) -> usize {
        self.shared.table().kept
    }

    /// The bytes the kept sessions are counted as holding, which are
    /// charged to the server's memory budget: for each, its name and a
    /// fixed amount, and for each of its subscriptions, the routing key and
    /// a fixed amount.
    pub fn kept_bytes(&self) -> usize {
        self.shared.table().bytes
    }

    /// Ends at most `SWEEP_MOST` of the kept sessions no connection has
    /// held for the bound's time by `now`, the oldest first. Called at the
    /// start of every drive of a connection. When none is due, which it
    /// learns from one load of an atomic, it takes no lock. When another
    /// thread holds the table's lock, it ends none and does not wait: the
    /// next call that finds one due tries again. When more are due than it
    /// ends, the next call goes on.
    pub(crate) fn sweep(&self, now: Nanos) {
        if now < self.shared.next_sweep.load(Ordering::Relaxed) {
            return;
        }
        if let Some(mut table) = self.shared.try_table() {
            self.shared.expire(&mut table, now, SWEEP_MOST);
        }
    }

    /// Claims the session of the client that presents `password` and
    /// `client_id`, for a new connection, at `now`. A connection that holds
    /// it is told it has been taken over. With `keep` off, a kept session
    /// is ended, and the new one lasts as long as the connection. With it
    /// on, a session newly kept is charged to `budget`.
    ///
    /// `judgement` says whether the gateway has judged the password and
    /// accepted it, and who the checks said the client is. A session
    /// belongs to the principal they established, within its tenant; where
    /// they established none, to the password, within the tenant they
    /// gave, if they gave one. Without a judgement, a
    /// claim that would keep a session, or end or take over one there is,
    /// is not made; nor is one for a client identifier that a client the
    /// gateway judged has claimed, since only the checks can say whether
    /// this client is the same caller.
    pub(crate) fn claim(
        &self,
        password: &[u8],
        judgement: Judgement<'_>,
        client_id: &[u8],
        keep: bool,
        budget: &Budget,
        now: Nanos,
    ) -> Result<Claimed, Unclaimed> {
        let limits = &self.shared.limits;
        let keep = keep && limits.max_kept > 0;
        if keep && client_id.len() > limits.max_client_id {
            return Err(Unclaimed::LongIdentifier);
        }
        let by_password = self.caller(password);
        let (judged, caller) = match judgement {
            Judgement::Unjudged => (false, by_password),
            Judgement::Accepted(Some(who)) if !who.principal.is_empty() => {
                (true, self.principal(who))
            }
            Judgement::Accepted(Some(who)) if !who.tenant.is_empty() => {
                (true, self.anonymous(&who.tenant, password))
            }
            Judgement::Accepted(_) => (true, by_password),
        };
        let name = name_of(&caller, client_id);
        let mut table = self.shared.table();
        self.shared.expire(&mut table, now, usize::MAX);
        let found = table
            .entries
            .get(&name)
            .map(|entry| lock(&entry.state).kept);
        if !judged && (keep || found.is_some() || table.judged_ids.contains_key(client_id)) {
            return Err(Unclaimed::Unjudged);
        }
        // A session newly kept is counted, and charged, before anything
        // changes: with no room, nothing does.
        let mut charge = Charge::new();
        if keep && found != Some(true) {
            let bytes = SESSION_BYTES + name.len();
            if !table.room(limits, &caller, 1, bytes) || !charge.hold(budget, bytes) {
                return Err(Unclaimed::NoRoom);
            }
            table.add(&caller, 1, bytes);
        }
        // A connection nobody judged under the same password and client
        // identifier cannot be told apart from this client: it goes. It
        // kept nothing.
        if caller != by_password {
            let unjudged = name_of(&by_password, client_id);
            if table
                .entries
                .get(&unjudged)
                .is_some_and(|entry| !entry.judged)
                && let Some(entry) = table.forget(&unjudged)
            {
                entry.taken.store(true, Ordering::Release);
            }
        }
        table.serial += 1;
        let serial = table.serial;
        let taken = Arc::new(AtomicBool::new(false));
        if judged && table.entries.get(&name).is_none_or(|entry| !entry.judged) {
            table.judged(&name);
        }
        let Table { entries, idle, .. } = &mut *table;
        let (state, present, resume, ended) = match entries.get_mut(&name) {
            Some(entry) => {
                // The older connection goes.
                entry.taken.store(true, Ordering::Release);
                if entry.holder.is_none() {
                    idle.remove(&entry.idle_since);
                }
                entry.holder = Some(serial);
                entry.judged |= judged;
                entry.taken = Arc::clone(&taken);
                let mut state = lock(&entry.state);
                state.holder = serial;
                let present = state.kept && keep;
                let mut ended = None;
                if !keep {
                    if state.kept {
                        ended = Some(state.charge.bytes());
                    }
                    state.clear();
                } else if !state.kept {
                    state.kept = true;
                    state.charge = charge;
                }
                let resume = if present {
                    let resume = state.subscriptions.iter();
                    resume.map(|(k, v)| (k.clone(), v.clone())).collect()
                } else {
                    Vec::new()
                };
                drop(state);
                (Arc::clone(&entry.state), present, resume, ended)
            }
            None => {
                let state = Arc::new(Mutex::new(State {
                    holder: serial,
                    kept: keep,
                    name_bytes: name.len(),
                    subscriptions: BTreeMap::new(),
                    charge,
                }));
                let entry = Entry {
                    holder: Some(serial),
                    judged,
                    taken: Arc::clone(&taken),
                    idle_since: (0, 0),
                    state: Arc::clone(&state),
                };
                entries.insert(name.clone(), entry);
                (state, false, Vec::new(), None)
            }
        };
        if let Some(bytes) = ended {
            table.remove(&caller, 1, bytes);
        }
        // The session claimed may have been the oldest one idle.
        self.shared.settle(&table);
        drop(table);
        Ok(Claimed {
            claim: Claim {
                shared: Arc::clone(&self.shared),
                name,
                serial,
                taken,
                state,
                seen: now,
                kept: keep,
            },
            present,
            resume,
        })
    }

    /// Two lanes of the table's keyed hash, each over the byte `lanes`
    /// gives it and then what `parts` writes. Each kind of caller has lane
    /// bytes of its own, so no caller of one kind gives the digest of a
    /// caller of another. From a digest nothing it was made of can be read
    /// back, and without the table's keys nothing can be found that gives
    /// it.
    fn digest(&self, lanes: [u8; 2], parts: impl Fn(&mut DefaultHasher)) -> Caller {
        let half = |lane: u8| {
            let mut hasher = self.shared.keys.build_hasher();
            hasher.write_u8(lane);
            parts(&mut hasher);
            hasher.finish().to_be_bytes()
        };
        let mut caller = [0; CALLER_BYTES];
        caller[..8].copy_from_slice(&half(lanes[0]));
        caller[8..].copy_from_slice(&half(lanes[1]));
        caller
    }

    /// The digest that stands for the caller who presents `credential`,
    /// where the checks gave neither a principal nor a tenant: the lanes 1
    /// and 2, over the credential.
    fn caller(&self, credential: &[u8]) -> Caller {
        self.digest([1, 2], |hasher| hasher.write(credential))
    }

    /// The digest that stands for the caller the checks established as
    /// `who`: the lanes 3 and 4, over the length of the tenant, the tenant
    /// and the principal. The length tells apart a tenant and principal
    /// that meet at another place.
    fn principal(&self, who: &Judged) -> Caller {
        self.digest([3, 4], |hasher| {
            hasher.write_usize(who.tenant.len());
            hasher.write(&who.tenant);
            hasher.write(&who.principal);
        })
    }

    /// The digest that stands for a client of `tenant` that presents
    /// `credential`, where the checks gave a tenant and no principal: the
    /// lanes 5 and 6, over the length of the tenant, the tenant and the
    /// credential. Clients of two tenants are two callers, whatever they
    /// present.
    fn anonymous(&self, tenant: &[u8], credential: &[u8]) -> Caller {
        self.digest([5, 6], |hasher| {
            hasher.write_usize(tenant.len());
            hasher.write(tenant);
            hasher.write(credential);
        })
    }
}

/// The name of the session of `caller` with `client_id`: the caller, then
/// the client identifier.
fn name_of(caller: &Caller, client_id: &[u8]) -> Bytes {
    let mut name = BytesMut::with_capacity(CALLER_BYTES + client_id.len());
    name.put_slice(caller);
    name.put_slice(client_id);
    name.freeze()
}

impl Default for Sessions {
    /// A table with the bounds [`SessionLimits::default`] gives.
    fn default() -> Sessions {
        Sessions::with_limits(SessionLimits::default())
    }
}

impl PartialEq for Sessions {
    /// Two handles are equal when they are the same table.
    fn eq(&self, other: &Sessions) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared)
    }
}

impl Eq for Sessions {}

impl fmt::Debug for Sessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sessions")
            .field("limits", &self.shared.limits)
            .field("kept", &self.kept())
            .finish()
    }
}

/// The caller at the front of a session's name.
fn caller_of(name: &[u8]) -> Caller {
    let mut caller = [0; CALLER_BYTES];
    caller.copy_from_slice(&name[..CALLER_BYTES]);
    caller
}

/// One connection's hold on its client's session. Dropping it lets go: a
/// kept session waits for the client to come back, any other is ended.
pub(crate) struct Claim {
    shared: Arc<Shared>,
    name: Bytes,
    serial: u64,
    taken: Arc<AtomicBool>,
    state: Arc<Mutex<State>>,
    /// The last time the connection was seen to: when it lets go, how long
    /// the session has been idle is counted from then.
    seen: Nanos,
    /// Whether the session outlives the connection, as it did when it was
    /// claimed.
    kept: bool,
}

impl Claim {
    /// What the connection is to count of the session as its own: for a
    /// session that lasts only as long as the connection, which nothing
    /// else charges, its name and the table's entry for it; for a kept
    /// session nothing, since the session charges what it holds itself.
    pub(crate) fn held(&self) -> usize {
        if self.kept {
            0
        } else {
            SESSION_BYTES + self.name.len()
        }
    }

    /// Whether the session outlives the connection.
    pub(crate) fn kept(&self) -> bool {
        self.kept
    }

    /// Whether a newer connection has taken the session over.
    pub(crate) fn taken(&self) -> bool {
        self.taken.load(Ordering::Acquire)
    }

    /// Notes that the connection was seen to at `now`.
    pub(crate) fn seen(&mut self, now: Nanos) {
        self.seen = self.seen.max(now);
    }

    /// Records a subscription that has been made, charging what it holds
    /// to `budget`. Returns false when the table, the caller's share of it
    /// or the budget has no room for it, in which case it is not recorded.
    /// Always true when the session is not kept.
    pub(crate) fn subscribed(&self, key: &Bytes, kept: Kept, budget: &Budget) -> bool {
        let limits = &self.shared.limits;
        let mut table = self.shared.table();
        let mut state = lock(&self.state);
        if state.holder != self.serial || !state.kept {
            return true;
        }
        let before = state.subscriptions.insert(key.clone(), kept);
        let held = state.charge.bytes();
        let bytes = state.bytes();
        let caller = caller_of(&self.name);
        let more = bytes.saturating_sub(held);
        if table.room(limits, &caller, 0, more) && state.charge.hold(budget, bytes) {
            table.add(&caller, 0, more);
            table.remove(&caller, 0, held.saturating_sub(bytes));
            return true;
        }
        match before {
            Some(before) => state.subscriptions.insert(key.clone(), before),
            None => state.subscriptions.remove(key),
        };
        false
    }

    /// Records where a subscription now resumes, and at what QoS.
    pub(crate) fn update(&self, key: &Bytes, kept: Kept) {
        let mut state = lock(&self.state);
        if state.holder == self.serial
            && state.kept
            && let Some(entry) = state.subscriptions.get_mut(key)
        {
            *entry = kept;
        }
    }

    /// Takes a subscription out of the session.
    pub(crate) fn unsubscribed(&self, key: &Bytes) {
        let mut table = self.shared.table();
        let mut state = lock(&self.state);
        if state.holder != self.serial || !state.kept {
            return;
        }
        if state.subscriptions.remove(key).is_some() {
            let held = state.charge.bytes();
            let bytes = state.bytes();
            state.charge.shrink(bytes);
            table.remove(&caller_of(&self.name), 0, held.saturating_sub(bytes));
        }
    }

    /// Ends the session for good: what it missed can no longer be had. The
    /// client is told no session is present when it next connects.
    pub(crate) fn lose(&self) {
        let mut table = self.shared.table();
        let Some(entry) = table.entries.get(&self.name) else {
            return;
        };
        if entry.holder != Some(self.serial) {
            return;
        }
        let mut state = lock(&entry.state);
        let ended = state.kept.then(|| state.charge.bytes());
        state.clear();
        drop(state);
        if let Some(bytes) = ended {
            table.remove(&caller_of(&self.name), 1, bytes);
        }
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut table = self.shared.table();
        let Some(entry) = table.entries.get(&self.name) else {
            return;
        };
        if entry.holder != Some(self.serial) {
            return;
        }
        if !lock(&entry.state).kept {
            table.forget(&self.name);
            return;
        }
        let Table {
            entries,
            idle,
            serial,
            ..
        } = &mut *table;
        if let Some(entry) = entries.get_mut(&self.name) {
            *serial += 1;
            entry.holder = None;
            entry.idle_since = (self.seen, *serial);
            idle.insert(entry.idle_since, self.name.clone());
        }
        self.shared.settle(&table);
    }
}

/// Locks a mutex, taking what it guards as it is if a thread that held it
/// panicked: every change to it is made whole before anything can panic.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_password_is_held_in_the_table() {
        let password = b"correct horse battery staple";
        let sessions = Sessions::default();
        let budget = Budget::unlimited();
        let judged = Judgement::Accepted(None);
        let claimed = sessions.claim(password, judged, b"meter-7", true, &budget, 0);
        let claimed = claimed.expect("room for a session");
        drop(claimed);
        let table = sessions.shared.table();
        assert_eq!(table.entries.len(), 1);
        for name in table.entries.keys() {
            assert!(!name.windows(password.len()).any(|w| w == password));
        }
    }

    /// The digest of `password` for a client with no principal and no
    /// tenant: two lanes of the table's keyed hash, over the bytes 1 and 2
    /// and the password.
    fn password_digest(sessions: &Sessions, password: &[u8]) -> Vec<u8> {
        let mut digest = Vec::new();
        for lane in [1, 2] {
            let mut hasher = sessions.shared.keys.build_hasher();
            hasher.write_u8(lane);
            hasher.write(password);
            digest.extend_from_slice(&hasher.finish().to_be_bytes());
        }
        digest
    }

    #[test]
    fn a_client_with_no_principal_and_no_tenant_is_named_by_its_password_digest() {
        let budget = Budget::unlimited();
        let no_one = Judged::default();
        let judgements = [
            Judgement::Unjudged,
            Judgement::Accepted(None),
            Judgement::Accepted(Some(&no_one)),
        ];
        for judgement in judgements {
            let sessions = Sessions::default();
            let keep = !matches!(judgement, Judgement::Unjudged);
            let claimed = sessions.claim(b"pw", judgement, b"k", keep, &budget, 0);
            let claimed = claimed.expect("claimed");
            let mut name = password_digest(&sessions, b"pw");
            name.extend_from_slice(b"k");
            let table = sessions.shared.table();
            let names: Vec<Vec<u8>> = table.entries.keys().map(|n| n.to_vec()).collect();
            assert_eq!(names, [name], "{judgement:?}");
            drop(table);
            drop(claimed);
        }
    }

    #[test]
    fn a_sweep_that_finds_the_table_locked_ends_nothing_and_waits_for_nothing() {
        use std::sync::mpsc;
        use std::thread;
        use std::time::Duration;

        let sessions = Sessions::with_limits(SessionLimits {
            max_idle: 1_000,
            ..SessionLimits::default()
        });
        let budget = Budget::new(1 << 20);
        let claimed = sessions.claim(b"pw", Judgement::Accepted(None), b"k", true, &budget, 0);
        drop(claimed.expect("room for a session"));
        let released = Arc::new(AtomicBool::new(false));
        let (held, is_held) = mpsc::channel();
        let (release, until_released) = mpsc::channel::<()>();
        let holder = {
            let sessions = sessions.clone();
            let released = Arc::clone(&released);
            thread::spawn(move || {
                let table = sessions.shared.table();
                held.send(())
                    .expect("the test waits for the lock to be held");
                // Held until the test lets go, or for five seconds: a sweep
                // that waited for the lock would go on only then.
                let _ = until_released.recv_timeout(Duration::from_secs(5));
                released.store(true, Ordering::SeqCst);
                drop(table);
            })
        };
        is_held.recv().expect("the lock is held");
        sessions.sweep(1_000);
        let waited = released.load(Ordering::SeqCst);
        let _ = release.send(());
        holder.join().expect("the holder ends");
        assert!(!waited, "the sweep waited for the lock");
        assert_eq!(
            sessions.kept(),
            1,
            "nothing is ended while the lock is held"
        );
        // With the lock free, the next sweep ends what is due.
        sessions.sweep(1_000);
        assert_eq!(sessions.kept(), 0);
        assert_eq!(budget.used(), 0);
    }
}
