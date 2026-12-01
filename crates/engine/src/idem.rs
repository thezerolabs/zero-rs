//! The table of commands a partition remembers having decided.

use std::collections::{HashMap, VecDeque};

use zr_core::{IdemKey, Lsn, hash64};

/// An idempotency key together with the hash of the routing key it was used
/// with: where an entry is filed. The entry holds the routing key itself,
/// which is what decides whether it is the command asked about.
type Scoped = (IdemKey, u64);

/// What is remembered about one command.
pub(crate) struct Entry {
    /// The routing key it was sent with.
    pub key: Box<[u8]>,
    /// Where its record is.
    pub lsn: Lsn,
    /// The reply it got, encoded.
    pub reply: Box<[u8]>,
    /// Which insert into the table it was, counted from zero: what its place
    /// in the queue of the oldest is known by.
    seq: u64,
}

impl Entry {
    /// What the entry counts against the table's byte limit.
    fn size(&self) -> usize {
        self.key.len() + self.reply.len()
    }
}

/// Idempotency keys and the replies that go with them, oldest forgotten
/// first once the table is over its limits.
///
/// The same idempotency key under another routing key is another command,
/// even when the two routing keys have the same hash. Of two such commands
/// only the first is remembered while it is held, so a repeat of the second
/// is decided again; a repeat of either never gets the other's reply.
///
/// The table is rebuilt from the log on replay, in the same order, so a
/// restart remembers what the running partition remembered.
///
/// The queue of the oldest knows each entry by the insert that made it, not
/// by its position in the log: a snapshot may hold one command twice at the
/// same position, and then only the later insert is the entry (DX0876).
pub(crate) struct IdemTable {
    map: HashMap<Scoped, Entry>,
    order: VecDeque<(u64, Scoped)>,
    /// The number of inserts so far, which numbers the next.
    inserts: u64,
    bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl IdemTable {
    pub(crate) fn new(max_entries: usize, max_bytes: usize) -> IdemTable {
        IdemTable {
            map: HashMap::new(),
            order: VecDeque::new(),
            inserts: 0,
            bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    /// The command sent with idempotency key `key` and routing key
    /// `routing`, if it is remembered.
    pub(crate) fn get(&self, key: IdemKey, routing: &[u8]) -> Option<&Entry> {
        self.map
            .get(&(key, hash64(routing)))
            .filter(|entry| *entry.key == *routing)
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    /// Remembers the command sent with idempotency key `key` and routing key
    /// `routing`, recorded at `lsn`, and its reply.
    pub(crate) fn insert(&mut self, key: IdemKey, routing: &[u8], lsn: Lsn, reply: &[u8]) {
        if self.max_entries == 0 {
            return;
        }
        let k = (key, hash64(routing));
        if let Some(held) = self.map.get(&k)
            && *held.key != *routing
        {
            // Another routing key with the same hash holds the place. It was
            // first, and it stays.
            return;
        }
        if routing.len() + reply.len() > self.max_bytes {
            // A command that can never fit is not remembered, and nothing
            // else is forgotten to make room for it. An older reply for the
            // same command would be stale, so it goes.
            if let Some(old) = self.map.remove(&k) {
                self.bytes -= old.size();
            }
            return;
        }
        let seq = self.inserts;
        self.inserts += 1;
        let entry = Entry {
            key: routing.into(),
            lsn,
            reply: reply.into(),
            seq,
        };
        self.bytes += entry.size();
        if let Some(old) = self.map.insert(k, entry) {
            self.bytes -= old.size();
        }
        self.order.push_back((seq, k));
        while self.map.len() > self.max_entries || self.bytes > self.max_bytes {
            let Some((seq, k)) = self.order.pop_front() else {
                break;
            };
            // An entry in the queue may be for a key that has since been
            // recorded again; only the current one counts.
            if self.map.get(&k).is_some_and(|e| e.seq == seq)
                && let Some(e) = self.map.remove(&k)
            {
                self.bytes -= e.size();
            }
        }
        if self.order.len() > 2 * self.max_entries + 64 {
            let map = &self.map;
            self.order
                .retain(|(seq, k)| map.get(k).is_some_and(|e| e.seq == *seq));
        }
    }

    /// The entries, oldest first, with their idempotency keys.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (IdemKey, &Entry)> {
        self.order
            .iter()
            .filter_map(|(seq, k)| self.map.get(k).filter(|e| e.seq == *seq).map(|e| (k.0, e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            t.insert(IdemKey(i as u128), b"", Lsn(i), &[i as u8; 10]);
        }
        assert_eq!(t.len(), 3);
        assert!(t.get(IdemKey(1), b"").is_none() && t.get(IdemKey(2), b"").is_none());
        assert_eq!(t.get(IdemKey(5), b"").unwrap().lsn, Lsn(5));
        let keys: Vec<u128> = t.entries().map(|(k, _)| k.0).collect();
        assert_eq!(keys, vec![3, 4, 5]);
    }

    #[test]
    fn keeps_within_its_byte_limit() {
        let mut t = IdemTable::new(100, 25);
        for i in 1..=4u64 {
            t.insert(IdemKey(i as u128), b"", Lsn(i), &[0u8; 10]);
        }
        assert_eq!(t.len(), 2);
        t.insert(IdemKey(9), b"", Lsn(9), &[0u8; 100]);
        assert!(
            t.get(IdemKey(9), b"").is_none(),
            "a reply over the limit is not kept"
        );
        assert_eq!(
            t.len(),
            2,
            "nothing else is forgotten to make room for a reply that cannot fit"
        );
        assert!(t.get(IdemKey(3), b"").is_some() && t.get(IdemKey(4), b"").is_some());
        assert_eq!(t.bytes, 20);
    }

    #[test]
    fn the_routing_key_counts_against_the_byte_limit() {
        let mut t = IdemTable::new(100, 25);
        t.insert(IdemKey(1), b"0123456789", Lsn(1), &[0u8; 10]);
        assert_eq!(t.bytes, 20);
        t.insert(IdemKey(2), b"0123456789", Lsn(2), &[0u8; 10]);
        assert!(t.get(IdemKey(1), b"0123456789").is_none());
        assert_eq!(t.bytes, 20);
        t.insert(IdemKey(3), &[7u8; 20], Lsn(3), &[0u8; 10]);
        assert!(
            t.get(IdemKey(3), &[7u8; 20]).is_none(),
            "30 bytes cannot fit"
        );
        assert_eq!((t.len(), t.bytes), (1, 20));
    }

    #[test]
    fn a_key_whose_new_reply_cannot_fit_is_forgotten() {
        let mut t = IdemTable::new(100, 25);
        t.insert(IdemKey(1), b"", Lsn(1), &[0u8; 10]);
        t.insert(IdemKey(2), b"", Lsn(2), &[0u8; 10]);
        t.insert(IdemKey(1), b"", Lsn(3), &[0u8; 100]);
        assert!(t.get(IdemKey(1), b"").is_none(), "no stale reply is left");
        assert!(t.get(IdemKey(2), b"").is_some());
        assert_eq!(t.bytes, 10);
        let keys: Vec<u128> = t.entries().map(|(k, _)| k.0).collect();
        assert_eq!(keys, vec![2]);
    }

    #[test]
    fn a_key_recorded_again_counts_once() {
        let mut t = IdemTable::new(2, 1000);
        t.insert(IdemKey(1), b"", Lsn(1), b"a");
        t.insert(IdemKey(1), b"", Lsn(2), b"bb");
        t.insert(IdemKey(2), b"", Lsn(3), b"c");
        assert_eq!(t.len(), 2);
        assert_eq!(&*t.get(IdemKey(1), b"").unwrap().reply, b"bb");
        t.insert(IdemKey(3), b"", Lsn(4), b"d");
        assert!(t.get(IdemKey(1), b"").is_none());
        assert_eq!(t.bytes, 2);
        for i in 0..1000u64 {
            t.insert(IdemKey(7), b"", Lsn(10 + i), b"x");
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
        t.insert(IdemKey(1), b"alice", Lsn(1), b"100");
        t.insert(IdemKey(0), b"alice", Lsn(0), b"");
        t.insert(IdemKey(0), b"alice", Lsn(0), b"");
        assert_eq!((t.len(), t.entries().count()), (2, 2));
        t.insert(IdemKey(0), b"alice", Lsn(2), b"b");
        t.insert(IdemKey(0), b"alice", Lsn(0), b"c");
        assert_eq!((t.len(), t.entries().count()), (2, 2));
        assert_eq!(&*t.get(IdemKey(0), b"alice").unwrap().reply, b"c");
        let keys: Vec<u128> = t.entries().map(|(k, _)| k.0).collect();
        assert_eq!(keys, vec![1, 0]);

        // The entry is the later insert, so what came between it and the
        // earlier one is forgotten first.
        let mut t = IdemTable::new(2, 1000);
        t.insert(IdemKey(1), b"", Lsn(1), b"a");
        t.insert(IdemKey(2), b"", Lsn(2), b"b");
        t.insert(IdemKey(1), b"", Lsn(1), b"a");
        t.insert(IdemKey(3), b"", Lsn(3), b"c");
        assert!(t.get(IdemKey(2), b"").is_none());
        assert!(t.get(IdemKey(1), b"").is_some() && t.get(IdemKey(3), b"").is_some());
        assert_eq!(t.bytes, 2);
    }

    #[test]
    fn the_same_key_for_another_routing_key_is_another_command() {
        let mut t = IdemTable::new(10, 1000);
        t.insert(IdemKey(1), b"seven", Lsn(1), b"7");
        t.insert(IdemKey(1), b"eight", Lsn(2), b"8");
        assert_eq!(t.len(), 2);
        assert_eq!(&*t.get(IdemKey(1), b"seven").unwrap().reply, b"7");
        assert_eq!(&*t.get(IdemKey(1), b"eight").unwrap().reply, b"8");
        assert!(t.get(IdemKey(1), b"nine").is_none());
    }

    #[test]
    fn routing_keys_with_the_same_hash_never_share_a_reply() {
        let (one, two) = colliding();
        let mut t = IdemTable::new(10, 1000);
        t.insert(IdemKey(1), &one, Lsn(1), b"first");
        assert!(t.get(IdemKey(1), &two).is_none());
        // The second is not remembered while the first is held, and the
        // first keeps its reply.
        t.insert(IdemKey(1), &two, Lsn(2), b"second");
        assert!(t.get(IdemKey(1), &two).is_none());
        assert_eq!(&*t.get(IdemKey(1), &one).unwrap().reply, b"first");
        assert_eq!((t.len(), t.bytes), (1, 8 + 5));
    }

    #[test]
    fn a_table_of_no_entries_remembers_nothing() {
        let mut t = IdemTable::new(0, 1000);
        t.insert(IdemKey(1), b"", Lsn(1), b"a");
        assert!(t.get(IdemKey(1), b"").is_none());
    }
}
