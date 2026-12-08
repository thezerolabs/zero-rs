//! The signing keys for tokens.

use std::fmt;

use aws_lc_rs::hmac;
use zr_base::wipe::Wiped;
use zr_base::{Entropy, EntropyError};

/// The most keys a [`Keys`] holds.
pub const MAX_KEYS: usize = 16;

/// The shortest secret accepted, in bytes. A shorter one would be the weak
/// point of HMAC-SHA-256.
pub const MIN_SECRET_LEN: usize = 32;

/// The longest secret accepted, in bytes.
pub const MAX_SECRET_LEN: usize = 256;

/// Why a change to a [`Keys`] was turned down.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The secret is shorter than [`MIN_SECRET_LEN`] or longer than
    /// [`MAX_SECRET_LEN`].
    SecretLength,
    /// A key with this id is already present.
    Duplicate(u32),
    /// The set already holds [`MAX_KEYS`] keys.
    Full,
    /// No key has this id.
    Unknown(u32),
    /// The key is the current one and cannot be removed.
    Current(u32),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::SecretLength => write!(
                f,
                "a secret must be {MIN_SECRET_LEN} to {MAX_SECRET_LEN} bytes long"
            ),
            KeyError::Duplicate(id) => write!(f, "key {id} is already present"),
            KeyError::Full => write!(f, "the key set already holds {MAX_KEYS} keys"),
            KeyError::Unknown(id) => write!(f, "no key has id {id}"),
            KeyError::Current(id) => write!(f, "key {id} is the current key"),
        }
    }
}

impl std::error::Error for KeyError {}

/// A small set of signing keys, each with a numeric id.
///
/// Exactly one key is current: it signs new tokens. Every key in the set
/// verifies tokens that name its id, which is what makes rotation possible
/// without refusing tokens that are still valid:
///
/// 1. [`add`](Keys::add) the new key everywhere tokens are verified;
/// 2. [`set_current`](Keys::set_current) it where tokens are issued;
/// 3. [`remove`](Keys::remove) the old key once every token it signed has
///    expired.
///
/// Key ids are not secret; they travel in the clear inside every token. Each
/// secret should be used for this purpose only, and by one service only: a
/// token is good wherever its key is held.
///
/// Each key is wiped when the set that holds it is dropped: AWS-LC's
/// `HMAC_CTX_cleanup` zeroes its key material on drop. A clone holds keys of
/// its own and wipes them when it is dropped. Copies made while a key was
/// built, and the caller's own bytes of the secret, are not the set's to wipe.
#[derive(Clone)]
pub struct Keys {
    /// Each key is boxed, so that the list moves a pointer and never a key.
    keys: Vec<(u32, Box<hmac::Key>)>,
    current: usize,
}

impl Keys {
    /// A set with one key, which is the current one.
    pub fn new(id: u32, secret: &[u8]) -> Result<Keys, KeyError> {
        let key = make_key(secret)?;
        Ok(Keys {
            keys: vec![(id, key)],
            current: 0,
        })
    }

    /// Generates a fresh 256-bit signing key from `entropy` and builds a
    /// [`Keys`] holding it as the current key.
    ///
    /// Production callers pass [`zr_base::OsEntropy`]; deterministic
    /// simulations pass [`zr_base::SimRng`].
    pub fn generate(id: u32, entropy: &dyn Entropy) -> Result<Keys, EntropyError> {
        let mut raw = [0u8; MIN_SECRET_LEN];
        entropy.fill_bytes(&mut raw)?;
        let secret = Wiped::new(raw);
        Ok(Keys::new(id, &*secret).expect("MIN_SECRET_LEN is always a valid secret length"))
    }

    /// Adds a key that verifies tokens but does not sign new ones.
    pub fn add(&mut self, id: u32, secret: &[u8]) -> Result<(), KeyError> {
        if self.contains(id) {
            return Err(KeyError::Duplicate(id));
        }
        if self.keys.len() >= MAX_KEYS {
            return Err(KeyError::Full);
        }
        self.keys.push((id, make_key(secret)?));
        Ok(())
    }

    /// Makes an existing key the one that signs new tokens.
    pub fn set_current(&mut self, id: u32) -> Result<(), KeyError> {
        self.current = self.index(id).ok_or(KeyError::Unknown(id))?;
        Ok(())
    }

    /// Adds a key and makes it the current one. The previous current key
    /// stays in the set and keeps verifying.
    pub fn rotate(&mut self, id: u32, secret: &[u8]) -> Result<(), KeyError> {
        self.add(id, secret)?;
        self.current = self.keys.len() - 1;
        Ok(())
    }

    /// Removes a key. Tokens that name it stop verifying. The current key
    /// cannot be removed.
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

    /// The id of the key that signs new tokens.
    pub fn current(&self) -> u32 {
        self.keys[self.current].0
    }

    /// Whether a key with this id is in the set.
    pub fn contains(&self, id: u32) -> bool {
        self.index(id).is_some()
    }

    /// The number of keys, which is never zero.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Always false: a set holds at least its current key.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The ids of all keys, in the order they were added.
    pub fn ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.keys.iter().map(|(id, _)| *id)
    }

    pub(crate) fn current_key(&self) -> (u32, &hmac::Key) {
        let (id, key) = &self.keys[self.current];
        (*id, key.as_ref())
    }

    pub(crate) fn get(&self, id: u32) -> Option<&hmac::Key> {
        self.index(id).map(|at| self.keys[at].1.as_ref())
    }

    /// The first id held here that `other` holds with another secret. Two
    /// keys are told apart by the tag each makes of one fixed message, so
    /// no secret is read, and nothing is kept.
    pub(crate) fn rebound(&self, other: &Keys) -> Option<u32> {
        const PROBE: &[u8] = b"token key probe";
        self.ids().find(|&id| {
            other.get(id).is_some_and(|theirs| {
                self.get(id).is_some_and(|ours| {
                    hmac::sign(ours, PROBE).as_ref() != hmac::sign(theirs, PROBE).as_ref()
                })
            })
        })
    }

    fn index(&self, id: u32) -> Option<usize> {
        self.keys.iter().position(|(have, _)| *have == id)
    }
}

impl fmt::Debug for Keys {
    /// Shows the ids only, never the secrets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keys")
            .field("ids", &self.ids().collect::<Vec<_>>())
            .field("current", &self.current())
            .finish()
    }
}

fn make_key(secret: &[u8]) -> Result<Box<hmac::Key>, KeyError> {
    if secret.len() < MIN_SECRET_LEN || secret.len() > MAX_SECRET_LEN {
        return Err(KeyError::SecretLength);
    }
    Ok(Box::new(hmac::Key::new(hmac::HMAC_SHA256, secret)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 32] = [0xA1; 32];
    const B: [u8; 32] = [0xB2; 32];

    #[test]
    fn a_new_set_has_one_current_key() {
        let keys = Keys::new(7, &A).unwrap();
        assert_eq!(keys.current(), 7);
        assert_eq!(keys.len(), 1);
        assert!(!keys.is_empty());
        assert!(keys.contains(7));
        assert!(!keys.contains(8));
        assert_eq!(keys.ids().collect::<Vec<_>>(), vec![7]);
    }

    #[test]
    fn secrets_have_length_limits() {
        assert_eq!(
            Keys::new(1, &[0u8; MIN_SECRET_LEN - 1]).err(),
            Some(KeyError::SecretLength)
        );
        assert_eq!(Keys::new(1, &[]).err(), Some(KeyError::SecretLength));
        assert!(Keys::new(1, &[0u8; MIN_SECRET_LEN]).is_ok());
        assert!(Keys::new(1, &[0u8; MAX_SECRET_LEN]).is_ok());
        assert_eq!(
            Keys::new(1, &[0u8; MAX_SECRET_LEN + 1]).err(),
            Some(KeyError::SecretLength)
        );
        let mut keys = Keys::new(1, &A).unwrap();
        assert_eq!(keys.add(2, &[0u8; 8]), Err(KeyError::SecretLength));
        assert_eq!(keys.rotate(2, &[0u8; 8]), Err(KeyError::SecretLength));
        assert_eq!(keys.len(), 1);
        assert_eq!(keys.current(), 1);
    }

    #[test]
    fn ids_are_unique() {
        let mut keys = Keys::new(1, &A).unwrap();
        assert_eq!(keys.add(1, &B), Err(KeyError::Duplicate(1)));
        assert_eq!(keys.rotate(1, &B), Err(KeyError::Duplicate(1)));
        assert_eq!(keys.len(), 1);
    }

    #[test]
    fn the_set_is_bounded() {
        let mut keys = Keys::new(0, &A).unwrap();
        for id in 1..MAX_KEYS as u32 {
            keys.add(id, &B).unwrap();
        }
        assert_eq!(keys.len(), MAX_KEYS);
        assert_eq!(keys.add(999, &B), Err(KeyError::Full));
        assert_eq!(keys.rotate(999, &B), Err(KeyError::Full));
        assert_eq!(keys.current(), 0);
        keys.remove(5).unwrap();
        keys.add(999, &B).unwrap();
        assert_eq!(keys.len(), MAX_KEYS);
    }

    #[test]
    fn rotation_changes_the_current_key_and_keeps_the_old_one() {
        let mut keys = Keys::new(1, &A).unwrap();
        keys.rotate(2, &B).unwrap();
        assert_eq!(keys.current(), 2);
        assert!(keys.contains(1));
        keys.set_current(1).unwrap();
        assert_eq!(keys.current(), 1);
        assert_eq!(keys.set_current(9), Err(KeyError::Unknown(9)));
        assert_eq!(keys.current(), 1);
    }

    #[test]
    fn removal_keeps_the_current_key_current() {
        let mut keys = Keys::new(1, &A).unwrap();
        keys.add(2, &B).unwrap();
        keys.rotate(3, &A).unwrap();
        keys.add(4, &B).unwrap();
        assert_eq!(keys.remove(3), Err(KeyError::Current(3)));
        assert_eq!(keys.remove(8), Err(KeyError::Unknown(8)));
        keys.remove(1).unwrap();
        assert_eq!(keys.current(), 3);
        keys.remove(4).unwrap();
        assert_eq!(keys.current(), 3);
        keys.remove(2).unwrap();
        assert_eq!(keys.current(), 3);
        assert_eq!(keys.ids().collect::<Vec<_>>(), vec![3]);
        assert_eq!(keys.current_key().0, 3);
        assert!(keys.get(3).is_some());
        assert!(keys.get(1).is_none());
    }

    #[test]
    fn debug_output_shows_no_secret() {
        let keys = Keys::new(1, &A).unwrap();
        let shown = format!("{keys:?}");
        assert!(shown.contains("ids"));
        assert!(!shown.to_lowercase().contains("a1a1"));
        assert!(!shown.contains("161"));
    }

    #[test]
    fn a_dropped_copy_of_keys_leaves_the_original_working() {
        let mut keys = Keys::new(1, &A).unwrap();
        keys.rotate(2, &B).unwrap();
        let probe = b"verify probe";
        let tag_before = hmac::sign(keys.get(1).unwrap(), probe);
        for _ in 0..3 {
            let copy = keys.clone();
            assert_eq!(
                hmac::sign(copy.get(2).unwrap(), probe).as_ref(),
                hmac::sign(keys.get(2).unwrap(), probe).as_ref()
            );
            drop(copy);
        }
        assert_eq!(
            hmac::sign(keys.get(1).unwrap(), probe).as_ref(),
            tag_before.as_ref()
        );
    }
}
