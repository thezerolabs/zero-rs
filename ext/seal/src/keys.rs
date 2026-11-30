//! The keys that seal and open.

use std::fmt;

use ring::aead;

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

#[derive(Clone)]
struct Entry {
    id: u32,
    algorithm: Algorithm,
    key: aead::LessSafeKey,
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
#[derive(Clone)]
pub struct KeyRing {
    keys: Vec<Entry>,
    current: usize,
}

impl KeyRing {
    /// A ring with one key, which is the current one.
    pub fn new(id: u32, algorithm: Algorithm, key: &[u8]) -> Result<KeyRing, KeyError> {
        Ok(KeyRing {
            keys: vec![entry(id, algorithm, key)?],
            current: 0,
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
        Ok(())
    }

    /// Makes an existing key the one that seals.
    pub fn set_current(&mut self, id: u32) -> Result<(), KeyError> {
        self.current = self.index(id).ok_or(KeyError::Unknown(id))?;
        Ok(())
    }

    /// Adds a key and makes it the current one. The previous current key
    /// stays in the ring and keeps opening.
    pub fn rotate(&mut self, id: u32, algorithm: Algorithm, key: &[u8]) -> Result<(), KeyError> {
        self.add(id, algorithm, key)?;
        self.current = self.keys.len() - 1;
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

    pub(crate) fn current_key(&self) -> (u32, &aead::LessSafeKey) {
        let entry = &self.keys[self.current];
        (entry.id, &entry.key)
    }

    pub(crate) fn get(&self, id: u32) -> Option<&aead::LessSafeKey> {
        self.index(id).map(|at| &self.keys[at].key)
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

fn entry(id: u32, algorithm: Algorithm, key: &[u8]) -> Result<Entry, KeyError> {
    if key.len() != KEY_LEN {
        return Err(KeyError::KeyLength);
    }
    let unbound = aead::UnboundKey::new(algorithm.ring(), key).map_err(|_| KeyError::KeyLength)?;
    Ok(Entry {
        id,
        algorithm,
        key: aead::LessSafeKey::new(unbound),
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
