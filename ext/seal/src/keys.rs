//! The keys that seal and open.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use ring::aead;
use zr_base::wipe::Wiped;

use crate::envelope;

/// The most keys a [`KeyRing`] holds.
pub const MAX_KEYS: usize = 64;

/// The length of every key, in bytes. Both algorithms take 256-bit keys.
pub const KEY_LEN: usize = 32;

/// The cipher a key is used with.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// AES-256 in Galois/Counter Mode.
    Aes256Gcm,
    /// ChaCha20 with the Poly1305 authenticator.
    ChaCha20Poly1305,
}

impl Algorithm {
    fn ring(self) -> &'static aead::Algorithm {
        match self {
            Algorithm::Aes256Gcm => &aead::AES_256_GCM,
            Algorithm::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        }
    }
}

/// Why a change to a [`KeyRing`] was turned down.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The key is not [`KEY_LEN`] bytes long.
    KeyLength,
    /// A key with this id is already present.
    Duplicate(u32),
    /// The ring already holds [`MAX_KEYS`] keys.
    Full,
    /// No key has this id.
    Unknown(u32),
    /// The key is the current one and cannot be removed.
    Current(u32),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::KeyLength => write!(f, "a key must be {KEY_LEN} bytes long"),
            KeyError::Duplicate(id) => write!(f, "key {id} is already present"),
            KeyError::Full => write!(f, "the key ring already holds {MAX_KEYS} keys"),
            KeyError::Unknown(id) => write!(f, "no key has id {id}"),
            KeyError::Current(id) => write!(f, "key {id} is the current key"),
        }
    }
}

impl std::error::Error for KeyError {}

/// Why a key was not retired by [`KeyRing::retire`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RetireError {
    /// No key has this id.
    Unknown(u32),
    /// The key is the current one: items are still being sealed with it.
    Current(u32),
    /// The references were taken from another ring, or from this one before
    /// a key was added to it or its current key changed, so items sealed
    /// since may not be in the count.
    Stale(u32),
    /// The count was never marked complete: see [`References::complete`].
    /// A count that walked nothing looks the same as one that found
    /// nothing, so only the caller can say it is whole.
    Incomplete(u32),
    /// This many items counted could not be read, or name no key of the
    /// ring: any of them may have been sealed with the key.
    Unread {
        /// The key.
        id: u32,
        /// The items that could not be read or named no key of the ring.
        count: u64,
    },
    /// This many of the items counted are sealed with the key.
    Referenced {
        /// The key.
        id: u32,
        /// The items sealed with it.
        count: u64,
    },
}

impl fmt::Display for RetireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RetireError::Unknown(id) => write!(f, "no key has id {id}"),
            RetireError::Current(id) => write!(f, "key {id} is the current key"),
            RetireError::Stale(id) => write!(
                f,
                "the ring has changed since the references were counted, so key {id} may seal items they missed: count them again"
            ),
            RetireError::Incomplete(id) => write!(
                f,
                "the count of the references was never marked complete, so key {id} may seal items it missed"
            ),
            RetireError::Unread { id, count } => write!(
                f,
                "{count} stored items could not be read or name no key of the ring, so any may be sealed with key {id}"
            ),
            RetireError::Referenced { id, count } => {
                write!(f, "key {id} still seals {count} stored items")
            }
        }
    }
}

impl std::error::Error for RetireError {}

/// Each key is boxed so that the ring's list moves a pointer, never the key,
/// and wiped when it is dropped.
#[derive(Clone)]
struct Entry {
    id: u32,
    algorithm: Algorithm,
    key: Box<Wiped<aead::LessSafeKey>>,
}

/// A small set of encryption keys, each with a numeric id and a cipher.
///
/// Exactly one key is current: it seals everything new. Every key in the
/// ring opens what was sealed under its id, which is what makes rotation
/// possible without rewriting what is stored:
///
/// 1. build the ring with the old key and [`rotate`](KeyRing::rotate) in the
///    new one, or [`add`](KeyRing::add) it and
///    [`set_current`](KeyRing::set_current) later;
/// 2. keep the old key in the ring for as long as anything sealed under it
///    is still stored: records in the log, stored replies and snapshots;
/// 3. [`remove`](KeyRing::remove) it only after that. What it sealed can
///    never be opened again without it.
///
/// Key ids are not secret; the id is stored in the clear in front of
/// everything sealed. Never give two different keys the same id, and never
/// reuse the id of a key that was removed.
///
/// A ring is handed to [`Sealed`](crate::Sealed) when the application is
/// built and does not change while it runs, so rotation takes effect at the
/// next start.
///
/// # Retiring a key
///
/// [`retire`](KeyRing::retire) removes a key only when nothing stored is
/// sealed with it. Once a node has started with another key current, items
/// sealed with the old key can only grow fewer, as the log releases its
/// records, snapshots are replaced and remembered replies are forgotten. So:
///
/// 1. start the node with the new key current;
/// 2. take [`references`](KeyRing::references) from the ring it runs with
///    ([`Sealed::keys`](crate::Sealed::keys)) and
///    [`count`](References::count) every item it stores: the log's records,
///    its snapshots and its remembered replies, with
///    [`count_unreadable`](References::count_unreadable) for any that could
///    not be read;
/// 3. mark the count [`complete`](References::complete) once every item is
///    in it;
/// 4. [`retire`](KeyRing::retire) the old key with that count, in a clone of
///    the ring it was taken from. It is refused, with the number of items,
///    while any item counted is sealed with it, and refused while any item
///    could not be read. Once it is retired there, the next start may leave
///    the key out.
///
/// A count belongs to the ring it was taken from as that ring stood: adding
/// a key or changing the current one, in that ring or a clone of it, makes
/// a count taken before refused as stale, since items sealed after it was
/// taken may not be in it. A clone keeps the ring's standing until it is
/// changed.
///
/// # Wiping
///
/// Each key is wiped when the ring that holds it is dropped: its bytes are
/// overwritten with zeros where the ring keeps them. A clone holds keys of
/// its own and wipes them when it is dropped. Copies made while a key was
/// built, and the caller's own bytes of it, are not the ring's to wipe
/// ([`Wiped`] says more).
#[derive(Clone)]
pub struct KeyRing {
    keys: Vec<Entry>,
    current: usize,
    /// Which standing of a ring this is: taken afresh, from a number no
    /// other ring in the process has had, whenever a key is added or the
    /// current key changes. A clone keeps it until it changes.
    generation: u64,
}

/// The source of [`KeyRing`] generations: each is used once in a process.
static GENERATIONS: AtomicU64 = AtomicU64::new(1);

fn next_generation() -> u64 {
    GENERATIONS.fetch_add(1, Ordering::Relaxed)
}

impl KeyRing {
    /// A ring with one key, which is the current one.
    pub fn new(id: u32, algorithm: Algorithm, key: &[u8]) -> Result<KeyRing, KeyError> {
        Ok(KeyRing {
            keys: vec![entry(id, algorithm, key)?],
            current: 0,
            generation: next_generation(),
        })
    }

    /// Adds a key that opens but does not seal.
    pub fn add(&mut self, id: u32, algorithm: Algorithm, key: &[u8]) -> Result<(), KeyError> {
        if self.contains(id) {
            return Err(KeyError::Duplicate(id));
        }
        if self.keys.len() >= MAX_KEYS {
            return Err(KeyError::Full);
        }
        self.keys.push(entry(id, algorithm, key)?);
        self.generation = next_generation();
        Ok(())
    }

    /// Makes an existing key the one that seals.
    pub fn set_current(&mut self, id: u32) -> Result<(), KeyError> {
        self.current = self.index(id).ok_or(KeyError::Unknown(id))?;
        self.generation = next_generation();
        Ok(())
    }

    /// Adds a key and makes it the current one. The previous current key
    /// stays in the ring and keeps opening.
    pub fn rotate(&mut self, id: u32, algorithm: Algorithm, key: &[u8]) -> Result<(), KeyError> {
        self.add(id, algorithm, key)?;
        self.current = self.keys.len() - 1;
        self.generation = next_generation();
        Ok(())
    }

    /// Removes a key. Whatever it sealed can no longer be opened. The
    /// current key cannot be removed.
    pub fn remove(&mut self, id: u32) -> Result<(), KeyError> {
        let at = self.index(id).ok_or(KeyError::Unknown(id))?;
        if at == self.current {
            return Err(KeyError::Current(id));
        }
        self.keys.remove(at);
        if at < self.current {
            self.current -= 1;
        }
        Ok(())
    }

    /// The id of the key that seals.
    pub fn current(&self) -> u32 {
        self.keys[self.current].id
    }

    /// The cipher of the key with this id, if the ring holds it.
    pub fn algorithm(&self, id: u32) -> Option<Algorithm> {
        self.index(id).map(|at| self.keys[at].algorithm)
    }

    /// Whether a key with this id is in the ring.
    pub fn contains(&self, id: u32) -> bool {
        self.index(id).is_some()
    }

    /// The number of keys, which is never zero.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Always false: a ring holds at least its current key.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The ids of all keys, in the order they were added.
    pub fn ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.keys.iter().map(|entry| entry.id)
    }

    /// A count of what refers to each key of this ring, with nothing
    /// counted yet. Count items into it with [`References::count`], and give
    /// it to [`retire`](KeyRing::retire).
    pub fn references(&self) -> References {
        References {
            counts: self.keys.iter().map(|entry| (entry.id, 0)).collect(),
            generation: self.generation,
            other: 0,
            complete: false,
        }
    }

    /// Removes the key `id` if none of the items counted in `references` is
    /// sealed with it. See "Retiring a key" above.
    ///
    /// # Errors
    ///
    /// * [`RetireError::Unknown`] if no key has this id.
    /// * [`RetireError::Current`] if it is the current key.
    /// * [`RetireError::Stale`] if `references` were taken from another ring,
    ///   or from this one (or the ring it was cloned from) before a key was
    ///   added or the current key changed.
    /// * [`RetireError::Incomplete`] if the count was never marked complete.
    /// * [`RetireError::Unread`], with the number of items, if any item
    ///   counted could not be read or named no key of the ring.
    /// * [`RetireError::Referenced`], with the number of items, if any item
    ///   counted is sealed with it.
    pub fn retire(&mut self, id: u32, references: &References) -> Result<(), RetireError> {
        let at = self.index(id).ok_or(RetireError::Unknown(id))?;
        if at == self.current {
            return Err(RetireError::Current(id));
        }
        let counted = references.counts.iter().find(|(held, _)| *held == id);
        let count = match counted {
            Some((_, count)) if references.generation == self.generation => *count,
            _ => return Err(RetireError::Stale(id)),
        };
        if !references.complete {
            return Err(RetireError::Incomplete(id));
        }
        if references.other > 0 {
            return Err(RetireError::Unread {
                id,
                count: references.other,
            });
        }
        if count > 0 {
            return Err(RetireError::Referenced { id, count });
        }
        self.keys.remove(at);
        if at < self.current {
            self.current -= 1;
        }
        Ok(())
    }

    pub(crate) fn current_key(&self) -> (u32, &aead::LessSafeKey) {
        let entry = &self.keys[self.current];
        (entry.id, &**entry.key)
    }

    pub(crate) fn get(&self, id: u32) -> Option<&aead::LessSafeKey> {
        self.index(id).map(|at| &**self.keys[at].key)
    }

    fn index(&self, id: u32) -> Option<usize> {
        self.keys.iter().position(|entry| entry.id == id)
    }
}

impl fmt::Debug for KeyRing {
    /// Shows the ids and ciphers only, never the keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<(u32, Algorithm)> = self
            .keys
            .iter()
            .map(|entry| (entry.id, entry.algorithm))
            .collect();
        f.debug_struct("KeyRing")
            .field("keys", &keys)
            .field("current", &self.current())
            .finish()
    }
}

/// The number of stored items sealed with each key of a ring, as
/// [`KeyRing::retire`] needs it. Made by [`KeyRing::references`]: it has a
/// count for each key that ring held, and remembers the ring as it stood.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct References {
    counts: Vec<(u32, u64)>,
    generation: u64,
    other: u64,
    complete: bool,
}

impl References {
    /// Counts one stored item, by the key id in its header
    /// ([`envelope::key_id`]). Nothing is opened, so this does not tell
    /// whether the item is genuine.
    pub fn count(&mut self, sealed: &[u8]) {
        let held = envelope::key_id(sealed)
            .and_then(|id| self.counts.iter_mut().find(|(held, _)| *held == id));
        match held {
            Some((_, count)) => *count += 1,
            None => self.other += 1,
        }
    }

    /// Counts every sealed item stored in a parsed log record: each fact in
    /// `record.facts()`, and `record.reply` when the record carries an
    /// idempotency key or a non-empty reply. Group and system records hold no
    /// sealed application items and are skipped.
    pub fn count_record(&mut self, record: &zr_core::record::RecordView<'_>) {
        if record.body.is_some() || record.system.is_some() {
            return;
        }
        if record.idem.is_some() || !record.reply.is_empty() {
            self.count(record.reply);
        }
        for fact in record.facts() {
            self.count(fact);
        }
    }

    /// The ids of the keys in this ring that currently have at least one
    /// counted reference, in the order the keys were added.
    pub fn referenced_ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.counts
            .iter()
            .filter_map(|&(id, count)| (count > 0).then_some(id))
    }

    /// The number of items counted that are sealed with the key `id`.
    pub fn of(&self, id: u32) -> u64 {
        self.counts
            .iter()
            .find(|(held, _)| *held == id)
            .map_or(0, |(_, count)| *count)
    }

    /// Each key of the ring with the number of items sealed with it, in the
    /// order the keys were added.
    pub fn counts(&self) -> impl Iterator<Item = (u32, u64)> + '_ {
        self.counts.iter().copied()
    }

    /// The number of items counted that name a key the ring did not hold, or
    /// whose header could not be read, with those counted by
    /// [`count_unreadable`](References::count_unreadable). They are not
    /// opened by this ring, and while there is any, no key is retired.
    pub fn other(&self) -> u64 {
        self.other
    }

    /// Counts a stored item that could not be read at all, so that its key
    /// is not known: while one is counted, no key is retired.
    pub fn count_unreadable(&mut self) {
        self.other += 1;
    }

    /// Marks the count complete: every stored item has been counted, the
    /// log's records, the snapshots and the remembered replies. A key is
    /// retired only with a complete count.
    pub fn complete(&mut self) {
        self.complete = true;
    }
}

fn entry(id: u32, algorithm: Algorithm, key: &[u8]) -> Result<Entry, KeyError> {
    if key.len() != KEY_LEN {
        return Err(KeyError::KeyLength);
    }
    let unbound = aead::UnboundKey::new(algorithm.ring(), key).map_err(|_| KeyError::KeyLength)?;
    Ok(Entry {
        id,
        algorithm,
        key: Box::new(Wiped::new(aead::LessSafeKey::new(unbound))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; KEY_LEN] = [0xA1; KEY_LEN];
    const B: [u8; KEY_LEN] = [0xB2; KEY_LEN];
    const GCM: Algorithm = Algorithm::Aes256Gcm;
    const CHACHA: Algorithm = Algorithm::ChaCha20Poly1305;

    #[test]
    fn a_new_ring_has_one_current_key() {
        let ring = KeyRing::new(7, GCM, &A).unwrap();
        assert_eq!(ring.current(), 7);
        assert_eq!(ring.len(), 1);
        assert!(!ring.is_empty());
        assert!(ring.contains(7));
        assert!(!ring.contains(8));
        assert_eq!(ring.algorithm(7), Some(GCM));
        assert_eq!(ring.algorithm(8), None);
        assert_eq!(ring.ids().collect::<Vec<_>>(), vec![7]);
    }

    #[test]
    fn keys_must_be_exactly_the_right_length() {
        for algorithm in [GCM, CHACHA] {
            for len in [0, 1, 16, 24, 31, 33, 64] {
                assert_eq!(
                    KeyRing::new(1, algorithm, &vec![0u8; len]).err(),
                    Some(KeyError::KeyLength),
                    "{algorithm:?} with {len} bytes"
                );
            }
            assert!(KeyRing::new(1, algorithm, &[0u8; KEY_LEN]).is_ok());
        }
        let mut ring = KeyRing::new(1, GCM, &A).unwrap();
        assert_eq!(ring.add(2, GCM, &[0u8; 16]), Err(KeyError::KeyLength));
        assert_eq!(ring.rotate(2, CHACHA, &[]), Err(KeyError::KeyLength));
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.current(), 1);
    }

    #[test]
    fn ids_are_unique() {
        let mut ring = KeyRing::new(1, GCM, &A).unwrap();
        assert_eq!(ring.add(1, CHACHA, &B), Err(KeyError::Duplicate(1)));
        assert_eq!(ring.rotate(1, GCM, &B), Err(KeyError::Duplicate(1)));
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.algorithm(1), Some(GCM));
    }

    #[test]
    fn the_ring_is_bounded() {
        let mut ring = KeyRing::new(0, GCM, &A).unwrap();
        for id in 1..MAX_KEYS as u32 {
            ring.add(id, CHACHA, &B).unwrap();
        }
        assert_eq!(ring.len(), MAX_KEYS);
        assert_eq!(ring.add(999, GCM, &B), Err(KeyError::Full));
        assert_eq!(ring.rotate(999, GCM, &B), Err(KeyError::Full));
        assert_eq!(ring.current(), 0);
        ring.remove(5).unwrap();
        ring.add(999, GCM, &B).unwrap();
        assert_eq!(ring.len(), MAX_KEYS);
    }

    #[test]
    fn rotation_changes_the_current_key_and_keeps_the_old_one() {
        let mut ring = KeyRing::new(1, GCM, &A).unwrap();
        ring.rotate(2, CHACHA, &B).unwrap();
        assert_eq!(ring.current(), 2);
        assert!(ring.contains(1));
        assert_eq!(ring.algorithm(1), Some(GCM));
        assert_eq!(ring.algorithm(2), Some(CHACHA));
        ring.set_current(1).unwrap();
        assert_eq!(ring.current(), 1);
        assert_eq!(ring.set_current(9), Err(KeyError::Unknown(9)));
        assert_eq!(ring.current(), 1);
    }

    #[test]
    fn removal_keeps_the_current_key_current() {
        let mut ring = KeyRing::new(1, GCM, &A).unwrap();
        ring.add(2, GCM, &B).unwrap();
        ring.rotate(3, CHACHA, &A).unwrap();
        ring.add(4, GCM, &B).unwrap();
        assert_eq!(ring.remove(3), Err(KeyError::Current(3)));
        assert_eq!(ring.remove(8), Err(KeyError::Unknown(8)));
        ring.remove(1).unwrap();
        assert_eq!(ring.current(), 3);
        ring.remove(4).unwrap();
        assert_eq!(ring.current(), 3);
        ring.remove(2).unwrap();
        assert_eq!(ring.current(), 3);
        assert_eq!(ring.ids().collect::<Vec<_>>(), vec![3]);
        assert_eq!(ring.current_key().0, 3);
        assert!(ring.get(3).is_some());
        assert!(ring.get(1).is_none());
    }

    #[test]
    fn debug_output_shows_no_key() {
        let ring = KeyRing::new(1, GCM, &A).unwrap();
        let shown = format!("{ring:?}");
        assert!(shown.contains("Aes256Gcm"));
        assert!(!shown.to_lowercase().contains("a1a1"));
        assert!(!shown.contains("161"));
    }
}
