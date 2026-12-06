//! The ids of tokens revoked before they expire.

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasherDefault, Hasher};

use zr_core::Timestamp;

use crate::token::TokenId;

/// The most revoked ids one [`TokenAuth`](crate::TokenAuth) holds at once.
///
/// With a cap on lifetimes an id is held for about one capped lifetime, so
/// this bounds the ids revoked within one; without a cap an id is held until
/// it is unrevoked ([`TokenAuth::revoke`](crate::TokenAuth::revoke)). Past
/// it, retire the key the tokens were signed with instead: that refuses all
/// of them at once, and their ids can then be unrevoked.
pub const MAX_REVOKED: usize = 16_384;

/// The time of an id held until it is unrevoked: it never runs out.
pub(crate) const FOREVER: Timestamp = Timestamp(u64::MAX);

/// Why a token id could not be revoked.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RevokeError {
    /// [`MAX_REVOKED`] ids are held already, and none of them has run out.
    /// None is dropped to make room, since a token it was dropped for would
    /// pass again. Without a cap on lifetimes none runs out: unrevoke some,
    /// or retire their key.
    Full,
    /// The time given as the token's expiry, plus the leeway, is not later
    /// than now. A token that expired then could not pass now anyway, so
    /// the time is wrong.
    Passed,
}

impl fmt::Display for RevokeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RevokeError::Full => write!(
                f,
                "{MAX_REVOKED} token ids are revoked and none has run out: unrevoke some, or retire their key"
            ),
            RevokeError::Passed => write!(
                f,
                "the token's expiry has passed already: give the time it really expires"
            ),
        }
    }
}

impl std::error::Error for RevokeError {}

/// Hashes a token id with a fixed mix, so that the crate draws no
/// randomness. The ids looked up come from tokens whose signature has been
/// checked, and the ids held from the operator, so nobody without a key can
/// choose ids that collide.
#[derive(Default)]
struct Mix(u64);

impl Hasher for Mix {
    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.0 = mix(self.0 ^ u64::from_le_bytes(word));
        }
    }

    fn write_u128(&mut self, n: u128) {
        // Both halves of the id reach every bit of the hash.
        self.0 = mix(n as u64 ^ mix((n >> 64) as u64));
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

/// The finaliser of SplitMix64.
fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The revoked ids, each with the time after which its token cannot pass
/// anyway, or [`FOREVER`]. One per check, so per edge core: a lookup reads
/// nothing shared.
#[derive(Clone, Default)]
pub(crate) struct Revoked {
    /// Each id as a number, with the expiry of its token.
    ids: HashMap<u128, Timestamp, BuildHasherDefault<Mix>>,
    /// The earliest expiry held, so that a revocation looks for ids that
    /// have run out only when one has.
    earliest: Timestamp,
}

impl Revoked {
    /// Revokes `id` until `until` plus `leeway`, or until it is removed if
    /// `until` is [`FOREVER`], at wall-clock time `now`. Ids whose time has
    /// passed by `now` are forgotten first. Revoking an id again keeps the
    /// later of the two times.
    pub(crate) fn insert(
        &mut self,
        id: TokenId,
        until: Timestamp,
        now: Timestamp,
        leeway: u64,
    ) -> Result<(), RevokeError> {
        let live = |until: &Timestamp| *until == FOREVER || until.0.saturating_add(leeway) > now.0;
        if !self.ids.is_empty() && !live(&self.earliest) {
            self.ids.retain(|_, until| live(until));
            self.earliest = self.ids.values().copied().min().unwrap_or(Timestamp(0));
        }
        if !live(&until) {
            // Its token could not pass anyway.
            return Ok(());
        }
        let key = u128::from_le_bytes(*id.as_bytes());
        if let Some(held) = self.ids.get_mut(&key) {
            *held = (*held).max(until);
            return Ok(());
        }
        if self.ids.len() >= MAX_REVOKED {
            return Err(RevokeError::Full);
        }
        self.earliest = if self.ids.is_empty() {
            until
        } else {
            self.earliest.min(until)
        };
        self.ids.insert(key, until);
        Ok(())
    }

    /// Revokes `id` as [`Revoked::insert`] does, but never fails: when the
    /// table is full, of the ids held and this one, the one whose time ends
    /// first is not held, being the closest to running out anyway. For a
    /// revoke read back from the server's log, which was already made.
    pub(crate) fn hold(&mut self, id: TokenId, until: Timestamp, now: Timestamp, leeway: u64) {
        if self.insert(id, until, now, leeway).is_ok() {
            return;
        }
        // Full, and the id is not held: every id held is live.
        let Some((&first, &ends)) = self.ids.iter().min_by_key(|&(_, until)| *until) else {
            return;
        };
        if ends >= until {
            return;
        }
        self.ids.remove(&first);
        self.ids.insert(u128::from_le_bytes(*id.as_bytes()), until);
        self.earliest = self.ids.values().copied().min().unwrap_or(Timestamp(0));
    }

    /// Forgets `id`. Whether it was held. The earliest time held stays
    /// what it was, which is no later than any left.
    pub(crate) fn remove(&mut self, id: &TokenId) -> bool {
        self.ids
            .remove(&u128::from_le_bytes(*id.as_bytes()))
            .is_some()
    }

    /// Whether `id` is revoked. A set with nothing in it is not hashed into.
    pub(crate) fn contains(&self, id: &TokenId) -> bool {
        !self.ids.is_empty() && self.ids.contains_key(&u128::from_le_bytes(*id.as_bytes()))
    }

    /// The number of ids held.
    pub(crate) fn len(&self) -> usize {
        self.ids.len()
    }
}

impl fmt::Debug for Revoked {
    /// The number of ids, not the ids.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Revoked")
            .field("ids", &self.ids.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEEWAY: u64 = 30;

    fn id(n: u8) -> TokenId {
        TokenId::new([n; 16])
    }

    #[test]
    fn ids_that_have_run_out_go_only_when_one_has() {
        let mut revoked = Revoked::default();
        revoked
            .insert(id(1), Timestamp(100), Timestamp(0), LEEWAY)
            .unwrap();
        revoked
            .insert(id(2), Timestamp(500), Timestamp(0), LEEWAY)
            .unwrap();
        assert_eq!(revoked.earliest, Timestamp(100));
        // Nothing has run out at 129: both stay.
        revoked
            .insert(id(3), Timestamp(900), Timestamp(129), LEEWAY)
            .unwrap();
        assert_eq!(revoked.len(), 3);
        // At 130 the first has: it goes, and the earliest moves on.
        revoked
            .insert(id(4), Timestamp(900), Timestamp(130), LEEWAY)
            .unwrap();
        assert_eq!(revoked.len(), 3);
        assert!(!revoked.contains(&id(1)));
        assert!(revoked.contains(&id(2)));
        assert_eq!(revoked.earliest, Timestamp(500));
        // Once every one has run out, the set is empty.
        revoked
            .insert(id(5), Timestamp(0), Timestamp(10_000), LEEWAY)
            .unwrap();
        assert_eq!(revoked.len(), 0);
        assert!(!revoked.contains(&id(2)));
    }

    #[test]
    fn ids_that_differ_in_either_half_hash_apart() {
        let mut low = [0u8; 16];
        let mut high = [0u8; 16];
        low[0] = 1;
        high[15] = 1;
        let hash = |bytes: [u8; 16]| {
            let mut hasher = Mix::default();
            hasher.write_u128(u128::from_le_bytes(bytes));
            hasher.finish()
        };
        assert_ne!(hash(low), hash(high));
        assert_ne!(hash(low), hash([0; 16]));
        assert_ne!(hash(high), hash([0; 16]));
        // Counters, as an issuer might use, spread over the low bits.
        let buckets: std::collections::HashSet<u64> = (0u128..1_024)
            .map(|n| hash(n.to_le_bytes()) & 1_023)
            .collect();
        assert!(buckets.len() > 600, "{} buckets of 1,024", buckets.len());
        // The generic path agrees with itself.
        let mut a = Mix::default();
        a.write(&[1, 2, 3]);
        let mut b = Mix::default();
        b.write(&[1, 2, 3]);
        assert_eq!(a.finish(), b.finish());
    }
}
