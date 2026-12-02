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
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::{BufMut, Bytes, BytesMut};
use zr_core::{Nanos, Position};
use zr_gateway::{Budget, Charge};

/// What a kept session is counted as holding beside the bytes of its name.
const SESSION_BYTES: usize = 128;

/// What each subscription of a kept session is counted as holding beside
/// the bytes of its key.
const SUBSCRIPTION_BYTES: usize = 64;

/// The bytes of the digest that stands for the caller at the front of a
/// session's name.
const CALLER_BYTES: usize = 16;

/// One day, in nanoseconds.
const DAY: Nanos = 24 * 60 * 60 * 1_000_000_000;

/// Who a session belongs to: a digest of the credential its client
/// presented.
type Caller = [u8; CALLER_BYTES];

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
    /// password the client presented with CONNECT, not an identity the
    /// gateway's checks establish: each password is a caller of its own,
    /// and every client without a password is the same caller. Where the
    /// checks accept any password, only `max_kept` and `max_bytes` bound a
    /// flood of kept sessions.
    pub max_kept_per_caller: usize,
    /// The most bytes one caller's kept sessions may be counted as holding.
    pub max_bytes_per_caller: usize,
    /// The longest client identifier a kept session may have, in bytes.
    /// MQTT 3.1.1 has a server take 1 to 23; a longer one is answered with
    /// return code 2. A session that lasts as long as its connection may
    /// have any.
    pub max_client_id: usize,
    /// How long a kept session that no connection holds lasts before it is
    /// ended, at the next CONNECT that names a session; it is charged until
    /// then. Zero sets no bound.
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
    /// The keys of the digest of a caller's credential: the table's own,
    /// drawn when it is made.
    keys: RandomState,
    table: Mutex<Table>,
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

    /// Ends the kept sessions no connection has held for `max_idle` by
    /// `now`. What they held is given back as they go.
    fn expire(&mut self, max_idle: Nanos, now: Nanos) {
        if max_idle == 0 {
            return;
        }
        while let Some(oldest) = self.idle.first_entry() {
            let (since, _) = *oldest.key();
            if now.saturating_sub(since) < max_idle {
                return;
            }
            let name = oldest.remove();
            if let Some(entry) = self.entries.remove(&name) {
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
    /// The claim would keep a session, or end or take over one there is,
    /// and the client's credential has not been judged: it must be, and
    /// accepted, before the claim is made again.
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
            }),
        }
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
        lock(&self.shared.table).kept
    }

    /// The bytes the kept sessions are counted as holding, which are
    /// charged to the server's memory budget: for each, its name and a
    /// fixed amount, and for each of its subscriptions, the routing key and
    /// a fixed amount.
    pub fn kept_bytes(&self) -> usize {
        lock(&self.shared.table).bytes
    }

    /// Claims the session of the client that presents `credential` and
    /// `client_id`, for a new connection, at `now`. A connection that holds
    /// it is told it has been taken over. With `keep` off, a kept session
    /// is ended, and the new one lasts as long as the connection. With it
    /// on, a session newly kept is charged to `budget`.
    ///
    /// `judged` says whether the gateway has judged the credential and
    /// accepted it. Without that, a claim that would keep a session, or
    /// end or take over one there is, is not made.
    pub(crate) fn claim(
        &self,
        credential: &[u8],
        client_id: &[u8],
        keep: bool,
        judged: bool,
        budget: &Budget,
        now: Nanos,
    ) -> Result<Claimed, Unclaimed> {
        let limits = &self.shared.limits;
        let keep = keep && limits.max_kept > 0;
        if keep && client_id.len() > limits.max_client_id {
            return Err(Unclaimed::LongIdentifier);
        }
        let caller = self.caller(credential);
        let mut name = BytesMut::with_capacity(CALLER_BYTES + client_id.len());
        name.put_slice(&caller);
        name.put_slice(client_id);
        let name = name.freeze();
        let mut table = lock(&self.shared.table);
        table.expire(limits.max_idle, now);
        let found = table
            .entries
            .get(&name)
            .map(|entry| lock(&entry.state).kept);
        if !judged && (keep || found.is_some()) {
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
        table.serial += 1;
        let serial = table.serial;
        let taken = Arc::new(AtomicBool::new(false));
        let Table { entries, idle, .. } = &mut *table;
        let (state, present, resume, ended) = match entries.get_mut(&name) {
            Some(entry) => {
                // The older connection goes.
                entry.taken.store(true, Ordering::Release);
                if entry.holder.is_none() {
                    idle.remove(&entry.idle_since);
                }
                entry.holder = Some(serial);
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
        drop(table);
        Ok(Claimed {
            claim: Claim {
                shared: Arc::clone(&self.shared),
                name,
                serial,
                taken,
                state,
                seen: now,
            },
            present,
            resume,
        })
    }

    /// The digest that stands for the caller who presents `credential`:
    /// two lanes of the table's keyed hash, each over the credential after
    /// a byte of its own. From it the credential cannot be read back, and
    /// without the table's keys no credential can be found that gives it.
    fn caller(&self, credential: &[u8]) -> Caller {
        let lane = |n: u8| {
            let mut hasher = self.shared.keys.build_hasher();
            hasher.write_u8(n);
            hasher.write(credential);
            hasher.finish().to_be_bytes()
        };
        let mut caller = [0; CALLER_BYTES];
        caller[..8].copy_from_slice(&lane(1));
        caller[8..].copy_from_slice(&lane(2));
        caller
    }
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
}

impl Claim {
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
        let mut table = lock(&self.shared.table);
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
        let mut table = lock(&self.shared.table);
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
        let mut table = lock(&self.shared.table);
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
        let mut table = lock(&self.shared.table);
        let Table {
            entries,
            idle,
            serial,
            ..
        } = &mut *table;
        let Some(entry) = entries.get_mut(&self.name) else {
            return;
        };
        if entry.holder != Some(self.serial) {
            return;
        }
        if lock(&entry.state).kept {
            *serial += 1;
            entry.holder = None;
            entry.idle_since = (self.seen, *serial);
            idle.insert(entry.idle_since, self.name.clone());
        } else {
            entries.remove(&self.name);
        }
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
        let claimed = sessions.claim(password, b"meter-7", true, true, &budget, 0);
        let claimed = claimed.expect("room for a session");
        drop(claimed);
        let table = lock(&sessions.shared.table);
        assert_eq!(table.entries.len(), 1);
        for name in table.entries.keys() {
            assert!(!name.windows(password.len()).any(|w| w == password));
        }
    }
}
