//! Who is subscribed to which key.

use std::collections::HashMap;

use bytes::Bytes;
use zr_core::Lsn;

/// The subscribers of one key.
pub(crate) struct Sub<T> {
    /// The key, shared with every item pushed for it.
    pub key: Bytes,
    /// Each subscriber, with the position that had to be durable before it
    /// was told that its subscription is in place.
    pub tokens: Vec<(T, Lsn)>,
}

/// Subscriptions by routing key.
pub(crate) struct Subs<T> {
    by_key: HashMap<Vec<u8>, Sub<T>>,
    count: usize,
}

impl<T: Clone + PartialEq> Subs<T> {
    pub(crate) fn new() -> Subs<T> {
        Subs {
            by_key: HashMap::new(),
            count: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.count
    }

    pub(crate) fn get(&self, key: &[u8]) -> Option<&Sub<T>> {
        self.by_key.get(key)
    }

    /// Adds a subscriber. Returns false if it was subscribed already.
    pub(crate) fn add(&mut self, key: &[u8], token: T, gate: Lsn) -> bool {
        let sub = match self.by_key.get_mut(key) {
            Some(sub) => sub,
            None => self.by_key.entry(key.to_vec()).or_insert_with(|| Sub {
                key: Bytes::copy_from_slice(key),
                tokens: Vec::new(),
            }),
        };
        if sub.tokens.iter().any(|(t, _)| *t == token) {
            return false;
        }
        sub.tokens.push((token, gate));
        self.count += 1;
        true
    }

    /// Removes a subscriber. Returns whether it was subscribed.
    pub(crate) fn remove(&mut self, key: &[u8], token: &T) -> bool {
        let Some(sub) = self.by_key.get_mut(key) else {
            return false;
        };
        let Some(at) = sub.tokens.iter().position(|(t, _)| t == token) else {
            return false;
        };
        sub.tokens.remove(at);
        self.count -= 1;
        if sub.tokens.is_empty() {
            self.by_key.remove(key);
        }
        true
    }

    /// Removes everyone and returns them, each with its key and gate. They
    /// come by key, and within a key in the order they subscribed. The order
    /// owes nothing to the map's hasher, so the same calls always give the
    /// same notices in the same order.
    pub(crate) fn drain(&mut self) -> Vec<(Bytes, T, Lsn)> {
        self.count = 0;
        let mut subs: Vec<Sub<T>> = self.by_key.drain().map(|(_, sub)| sub).collect();
        subs.sort_unstable_by(|a, b| a.key.cmp(&b.key));
        let mut all = Vec::new();
        for sub in subs {
            for (token, gate) in sub.tokens {
                all.push((sub.key.clone(), token, gate));
            }
        }
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everyone_is_drained_by_key_then_in_the_order_they_came() {
        let mut s: Subs<u32> = Subs::new();
        for (i, key) in [&b"m"[..], b"c", b"x", b"a", b"c", b"q"]
            .into_iter()
            .enumerate()
        {
            assert!(s.add(key, i as u32, Lsn(i as u64)));
        }
        let drained: Vec<(Vec<u8>, u32)> = s
            .drain()
            .into_iter()
            .map(|(key, token, _)| (key.to_vec(), token))
            .collect();
        let expected: Vec<(Vec<u8>, u32)> = [
            (&b"a"[..], 3),
            (b"c", 1),
            (b"c", 4),
            (b"m", 0),
            (b"q", 5),
            (b"x", 2),
        ]
        .into_iter()
        .map(|(key, token)| (key.to_vec(), token))
        .collect();
        assert_eq!(drained, expected);
        assert_eq!(s.len(), 0);
    }

    #[test]
    fn add_remove_and_count() {
        let mut s: Subs<u32> = Subs::new();
        assert!(s.add(b"a", 1, Lsn(5)));
        assert!(s.add(b"a", 2, Lsn(6)));
        assert!(
            !s.add(b"a", 1, Lsn(7)),
            "subscribing twice is one subscription"
        );
        assert!(s.add(b"b", 1, Lsn(8)));
        assert_eq!(s.len(), 3);
        assert_eq!(s.get(b"a").unwrap().tokens, vec![(1, Lsn(5)), (2, Lsn(6))]);
        assert!(s.remove(b"a", &1));
        assert!(!s.remove(b"a", &1));
        assert!(!s.remove(b"zz", &1));
        assert!(s.remove(b"a", &2));
        assert!(
            s.get(b"a").is_none(),
            "a key with no subscribers is forgotten"
        );
        let rest = s.drain();
        assert_eq!(rest, vec![(Bytes::from_static(b"b"), 1, Lsn(8))]);
        assert_eq!(s.len(), 0);
    }
}
