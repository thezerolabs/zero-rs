//! The table of commands a partition remembers having decided.

use std::collections::{HashMap, VecDeque};

use zr_core::{IdemKey, Lsn};

/// An idempotency key together with the hash of the routing key it was used
/// with. The same key used for another routing key is another command.
pub(crate) type Scoped = (IdemKey, u64);

/// What is remembered about one command.
pub(crate) struct Entry {
    /// Where its record is.
    pub lsn: Lsn,
    /// The reply it got, encoded.
    pub reply: Box<[u8]>,
}

/// Idempotency keys and the replies that go with them, oldest forgotten
/// first once the table is over its limits.
///
/// The table is rebuilt from the log on replay, in the same order, so a
/// restart remembers what the running partition remembered.
pub(crate) struct IdemTable {
    map: HashMap<Scoped, Entry>,
    order: VecDeque<(Lsn, Scoped)>,
    bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl IdemTable {
    pub(crate) fn new(max_entries: usize, max_bytes: usize) -> IdemTable {
        IdemTable {
            map: HashMap::new(),
            order: VecDeque::new(),
            bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    pub(crate) fn get(&self, key: IdemKey, scope: u64) -> Option<&Entry> {
        self.map.get(&(key, scope))
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    pub(crate) fn insert(&mut self, key: IdemKey, scope: u64, lsn: Lsn, reply: &[u8]) {
        if self.max_entries == 0 {
            return;
        }
        let k = (key, scope);
        if reply.len() > self.max_bytes {
            // A reply that can never fit is not remembered, and nothing else
            // is forgotten to make room for it. An older reply for the same
            // key would be stale, so it goes.
            if let Some(old) = self.map.remove(&k) {
                self.bytes -= old.reply.len();
            }
            return;
        }
        if let Some(old) = self.map.insert(
            k,
            Entry {
                lsn,
                reply: reply.into(),
            },
        ) {
            self.bytes -= old.reply.len();
        }
        self.bytes += reply.len();
        self.order.push_back((lsn, k));
        while self.map.len() > self.max_entries || self.bytes > self.max_bytes {
            let Some((at, k)) = self.order.pop_front() else {
                break;
            };
            // An entry in the queue may be for a key that has since been
            // recorded again; only the current one counts.
            if self.map.get(&k).is_some_and(|e| e.lsn == at)
                && let Some(e) = self.map.remove(&k)
            {
                self.bytes -= e.reply.len();
            }
        }
        if self.order.len() > 2 * self.max_entries + 64 {
            let map = &self.map;
            self.order
                .retain(|(at, k)| map.get(k).is_some_and(|e| e.lsn == *at));
        }
    }

    /// The entries, oldest first.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (Scoped, &Entry)> {
        self.order
            .iter()
            .filter_map(|(at, k)| self.map.get(k).filter(|e| e.lsn == *at).map(|e| (*k, e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forgets_the_oldest_first() {
        let mut t = IdemTable::new(3, 1000);
        for i in 1..=5u64 {
            t.insert(IdemKey(i as u128), 0, Lsn(i), &[i as u8; 10]);
        }
        assert_eq!(t.len(), 3);
        assert!(t.get(IdemKey(1), 0).is_none() && t.get(IdemKey(2), 0).is_none());
        assert_eq!(t.get(IdemKey(5), 0).unwrap().lsn, Lsn(5));
        let keys: Vec<u128> = t.entries().map(|((k, _), _)| k.0).collect();
        assert_eq!(keys, vec![3, 4, 5]);
    }

    #[test]
    fn keeps_within_its_byte_limit() {
        let mut t = IdemTable::new(100, 25);
        for i in 1..=4u64 {
            t.insert(IdemKey(i as u128), 0, Lsn(i), &[0u8; 10]);
        }
        assert_eq!(t.len(), 2);
        t.insert(IdemKey(9), 0, Lsn(9), &[0u8; 100]);
        assert!(
            t.get(IdemKey(9), 0).is_none(),
            "a reply over the limit is not kept"
        );
        assert_eq!(
            t.len(),
            2,
            "nothing else is forgotten to make room for a reply that cannot fit"
        );
        assert!(t.get(IdemKey(3), 0).is_some() && t.get(IdemKey(4), 0).is_some());
        assert_eq!(t.bytes, 20);
    }

    #[test]
    fn a_key_whose_new_reply_cannot_fit_is_forgotten() {
        let mut t = IdemTable::new(100, 25);
        t.insert(IdemKey(1), 0, Lsn(1), &[0u8; 10]);
        t.insert(IdemKey(2), 0, Lsn(2), &[0u8; 10]);
        t.insert(IdemKey(1), 0, Lsn(3), &[0u8; 100]);
        assert!(t.get(IdemKey(1), 0).is_none(), "no stale reply is left");
        assert!(t.get(IdemKey(2), 0).is_some());
        assert_eq!(t.bytes, 10);
        let keys: Vec<u128> = t.entries().map(|((k, _), _)| k.0).collect();
        assert_eq!(keys, vec![2]);
    }

    #[test]
    fn a_key_recorded_again_counts_once() {
        let mut t = IdemTable::new(2, 1000);
        t.insert(IdemKey(1), 0, Lsn(1), b"a");
        t.insert(IdemKey(1), 0, Lsn(2), b"bb");
        t.insert(IdemKey(2), 0, Lsn(3), b"c");
        assert_eq!(t.len(), 2);
        assert_eq!(&*t.get(IdemKey(1), 0).unwrap().reply, b"bb");
        t.insert(IdemKey(3), 0, Lsn(4), b"d");
        assert!(t.get(IdemKey(1), 0).is_none());
        assert_eq!(t.bytes, 2);
        for i in 0..1000u64 {
            t.insert(IdemKey(7), 0, Lsn(10 + i), b"x");
        }
        assert!(t.order.len() < 200, "stale queue entries are cleared out");
    }

    #[test]
    fn the_same_key_for_another_routing_key_is_another_command() {
        let mut t = IdemTable::new(10, 1000);
        t.insert(IdemKey(1), 7, Lsn(1), b"seven");
        t.insert(IdemKey(1), 8, Lsn(2), b"eight");
        assert_eq!(t.len(), 2);
        assert_eq!(&*t.get(IdemKey(1), 7).unwrap().reply, b"seven");
        assert_eq!(&*t.get(IdemKey(1), 8).unwrap().reply, b"eight");
        assert!(t.get(IdemKey(1), 9).is_none());
    }

    #[test]
    fn a_table_of_no_entries_remembers_nothing() {
        let mut t = IdemTable::new(0, 1000);
        t.insert(IdemKey(1), 0, Lsn(1), b"a");
        assert!(t.get(IdemKey(1), 0).is_none());
    }
}
