//! Sessions kept by client identifier, shared by the connections of one
//! server.
//!
//! A session is the subscriptions of a client that connected with the
//! clean-session flag off, each with the position its pushes resume after.
//! The log is what holds the messages: a session holds only where the
//! client got to in it. A connection claims its client's session when it
//! connects, and lets go of it when it ends.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::{BufMut, Bytes, BytesMut};
use zr_core::Position;
use zr_gateway::{Budget, Charge};

/// What a kept session is counted as holding beside the bytes of its name.
const SESSION_BYTES: usize = 128;

/// What each subscription of a kept session is counted as holding beside
/// the bytes of its key.
const SUBSCRIPTION_BYTES: usize = 64;

/// The sessions MQTT clients asked to have kept, by client identifier and
/// password.
///
/// A handle: every clone of it is the same table, so every connection
/// whose [`MqttConfig`](crate::MqttConfig) was cloned from one value shares
/// one. A new table, made by [`Sessions::new`] or by
/// `MqttConfig::default()`, starts empty. Sessions are held in memory only:
/// a server that restarts has none, and tells each client so.
#[derive(Clone)]
pub struct Sessions {
    shared: Arc<Shared>,
}

struct Shared {
    /// The most sessions kept at once.
    max_kept: usize,
    table: Mutex<Table>,
}

#[derive(Default)]
struct Table {
    /// Every session a connection holds, and every session kept.
    entries: BTreeMap<Bytes, Entry>,
    /// The kept sessions no connection holds, by when they were let go of.
    idle: BTreeMap<u64, Bytes>,
    /// How many sessions are kept.
    kept: usize,
    /// Counts claims and departures, so that each has a number of its own.
    serial: u64,
}

struct Entry {
    /// The claim that holds the session, if one does.
    holder: Option<u64>,
    /// Tells the holder that a newer connection has taken over.
    taken: Arc<AtomicBool>,
    /// When the session was let go of: its place in `Table::idle`, while no
    /// claim holds it.
    idle_since: u64,
    state: Arc<Mutex<State>>,
}

/// What a session holds.
struct State {
    /// The claim that may change it.
    holder: u64,
    /// Whether it outlives its connection.
    kept: bool,
    /// The bytes of its name: the password and the client identifier.
    name_bytes: usize,
    subscriptions: BTreeMap<Bytes, Kept>,
    /// The memory the session is counted as holding, charged to the budget
    /// of the connection that first gave it some.
    charge: Charge,
}

impl State {
    /// What the session is counted as holding.
    fn bytes(&self) -> usize {
        let subscriptions: usize = self
            .subscriptions
            .keys()
            .map(|key| key.len() + SUBSCRIPTION_BYTES)
            .sum();
        SESSION_BYTES + self.name_bytes + subscriptions
    }

    /// Forgets everything, and stops being kept.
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

impl Sessions {
    /// A table that keeps at most `max_kept` sessions. When it is full, a
    /// new session takes the place of the one no connection has held for
    /// longest; when every kept session is held, a client that asks for one
    /// more is answered with CONNACK return code 3. Zero keeps none: every
    /// client is then told no session is present.
    pub fn new(max_kept: usize) -> Sessions {
        Sessions {
            shared: Arc::new(Shared {
                max_kept,
                table: Mutex::new(Table::default()),
            }),
        }
    }

    /// The most sessions kept at once.
    pub fn max_kept(&self) -> usize {
        self.shared.max_kept
    }

    /// How many sessions are kept now, held by a connection or not.
    pub fn kept(&self) -> usize {
        lock(&self.shared.table).kept
    }

    /// Claims the session of the client that presents `credential` and
    /// `client_id`, for a new connection. A connection that holds it is
    /// told it has been taken over. With `keep` off, a kept session is
    /// ended, and the new one lasts as long as the connection. None when
    /// a session should be kept and there is no room for one.
    pub(crate) fn claim(&self, credential: &[u8], client_id: &[u8], keep: bool) -> Option<Claimed> {
        let keep = keep && self.shared.max_kept > 0;
        let name = name(credential, client_id);
        let mut table = lock(&self.shared.table);
        let Table {
            entries,
            idle,
            kept,
            serial,
        } = &mut *table;
        *serial += 1;
        let claim_serial = *serial;
        let taken = Arc::new(AtomicBool::new(false));
        let found = entries.get(&name).map(|entry| lock(&entry.state).kept);
        // Room for one more kept session, made by letting go of the one
        // idle longest, if it will be needed.
        if keep && found != Some(true) && *kept >= self.shared.max_kept {
            let (_, oldest) = idle.pop_first()?;
            entries.remove(&oldest);
            *kept -= 1;
        }
        let (state, present, resume) = match entries.get_mut(&name) {
            Some(entry) => {
                // The older connection goes.
                entry.taken.store(true, Ordering::Release);
                if entry.holder.is_none() {
                    idle.remove(&entry.idle_since);
                }
                entry.holder = Some(claim_serial);
                entry.taken = Arc::clone(&taken);
                let mut state = lock(&entry.state);
                state.holder = claim_serial;
                let present = state.kept && keep;
                if !keep {
                    if state.kept {
                        *kept -= 1;
                    }
                    state.clear();
                } else if !state.kept {
                    state.kept = true;
                    *kept += 1;
                }
                let resume = if present {
                    let resume = state.subscriptions.iter();
                    resume.map(|(k, v)| (k.clone(), v.clone())).collect()
                } else {
                    Vec::new()
                };
                drop(state);
                (Arc::clone(&entry.state), present, resume)
            }
            None => {
                let state = Arc::new(Mutex::new(State {
                    holder: claim_serial,
                    kept: keep,
                    name_bytes: name.len(),
                    subscriptions: BTreeMap::new(),
                    charge: Charge::new(),
                }));
                let entry = Entry {
                    holder: Some(claim_serial),
                    taken: Arc::clone(&taken),
                    idle_since: 0,
                    state: Arc::clone(&state),
                };
                entries.insert(name.clone(), entry);
                if keep {
                    *kept += 1;
                }
                (state, false, Vec::new())
            }
        };
        drop(table);
        Some(Claimed {
            claim: Claim {
                shared: Arc::clone(&self.shared),
                name,
                serial: claim_serial,
                taken,
                state,
            },
            present,
            resume,
        })
    }
}

impl Default for Sessions {
    /// A table of up to 65,536 kept sessions.
    fn default() -> Sessions {
        Sessions::new(65_536)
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
            .field("max_kept", &self.shared.max_kept)
            .field("kept", &self.kept())
            .finish()
    }
}

/// One connection's hold on its client's session. Dropping it lets go: a
/// kept session waits for the client to come back, any other is ended.
pub(crate) struct Claim {
    shared: Arc<Shared>,
    name: Bytes,
    serial: u64,
    taken: Arc<AtomicBool>,
    state: Arc<Mutex<State>>,
}

impl Claim {
    /// Whether a newer connection has taken the session over.
    pub(crate) fn taken(&self) -> bool {
        self.taken.load(Ordering::Acquire)
    }

    /// Changes the session, if this claim still holds it and it is kept.
    fn change<T>(&self, f: impl FnOnce(&mut State) -> T) -> Option<T> {
        let mut state = lock(&self.state);
        (state.holder == self.serial && state.kept).then(|| f(&mut state))
    }

    /// Records a subscription that has been made, charging what it holds
    /// to `budget`. Returns false when the budget has no room for it, in
    /// which case it is not recorded. Always true when the session is not
    /// kept.
    pub(crate) fn subscribed(&self, key: &Bytes, kept: Kept, budget: &Budget) -> bool {
        self.change(|state| {
            let before = state.subscriptions.insert(key.clone(), kept);
            let bytes = state.bytes();
            if state.charge.hold(budget, bytes) {
                return true;
            }
            match before {
                Some(before) => state.subscriptions.insert(key.clone(), before),
                None => state.subscriptions.remove(key),
            };
            false
        })
        .unwrap_or(true)
    }

    /// Records where a subscription now resumes, and at what QoS.
    pub(crate) fn update(&self, key: &Bytes, kept: Kept) {
        self.change(|state| {
            if let Some(entry) = state.subscriptions.get_mut(key) {
                *entry = kept;
            }
        });
    }

    /// Takes a subscription out of the session.
    pub(crate) fn unsubscribed(&self, key: &Bytes) {
        self.change(|state| {
            if state.subscriptions.remove(key).is_some() {
                let bytes = state.bytes();
                state.charge.shrink(bytes);
            }
        });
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
        let was_kept = state.kept;
        state.clear();
        drop(state);
        if was_kept {
            table.kept -= 1;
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
            entry.idle_since = *serial;
            idle.insert(*serial, self.name.clone());
        } else {
            entries.remove(&self.name);
        }
    }
}

/// The name of a session: the client identifier, under the password it
/// was presented with. A client that presents another password is another
/// client.
fn name(credential: &[u8], client_id: &[u8]) -> Bytes {
    let mut name = BytesMut::with_capacity(4 + credential.len() + client_id.len());
    // A password is at most 65,535 bytes long.
    name.put_u32(u32::try_from(credential.len()).unwrap_or(u32::MAX));
    name.put_slice(credential);
    name.put_slice(client_id);
    name.freeze()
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
        let claimed = sessions.claim(password, b"meter-7", true);
        let claimed = claimed.expect("room for a session");
        drop(claimed);
        let table = lock(&sessions.shared.table);
        assert_eq!(table.entries.len(), 1);
        for name in table.entries.keys() {
            assert!(!name.windows(password.len()).any(|w| w == password));
        }
    }
}
