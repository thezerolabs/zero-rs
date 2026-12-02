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
/// even when the two routing keys have the same hash, and each such command
/// is remembered with its own reply. The routing key's bytes are compared on
/// every lookup, so a repeat of one never gets the other's reply.
///
/// An entry is filed under its idempotency key and the hash of its routing
/// key. The first routing key at a place takes it in `map`; others with the
/// same hash under the same idempotency key, which only a client that builds
/// them can send, wait in `shared` under the same place. So an entry costs
/// what it did when only the first was remembered, and a lookup looks past
/// `map` only when the place holds another routing key.
///
/// The table is rebuilt from the log on replay, in the same order, so a
/// restart remembers what the running partition remembered.
///
/// The queue of the oldest knows each entry by the insert that made it, not
/// by its position in the log: a snapshot may hold one command twice at the
/// same position, and then only the later insert is the entry (D479).
pub(crate) struct IdemTable {
    map: HashMap<Scoped, Entry>,
    /// The entries whose place in `map` is held by another routing key with
    /// the same hash, oldest insert first. A place is here only while it is
    /// held in `map`.
    shared: HashMap<Scoped, Vec<Entry>>,
    /// How many entries `shared` holds.
    sharing: usize,
    order: VecDeque<(u64, Scoped)>,
    /// The number of inserts so far, which numbers the next.
    inserts: u64,
    bytes: usize,
    max_entries: usize,
    max_bytes: usize,
    /// What files a routing key: `hash64`, or a hash the tests of this
    /// module choose, so that they can put many routing keys at one place.
    #[cfg(test)]
    hash: fn(&[u8]) -> u64,
}

/// Whether two routing keys are the same. The tests of this module count how
/// often the table compares two.
fn same(a: &[u8], b: &[u8]) -> bool {
    #[cfg(test)]
    tests::COMPARED.with(|c| c.set(c.get() + 1));
    a == b
}

impl IdemTable {
    pub(crate) fn new(max_entries: usize, max_bytes: usize) -> IdemTable {
        IdemTable {
            map: HashMap::new(),
            shared: HashMap::new(),
            sharing: 0,
            order: VecDeque::new(),
            inserts: 0,
            bytes: 0,
            max_entries,
            max_bytes,
            #[cfg(test)]
            hash: hash64,
        }
    }

    /// A table that files a routing key by `hash` instead of `hash64`.
    #[cfg(test)]
    fn with_hash(max_entries: usize, max_bytes: usize, hash: fn(&[u8]) -> u64) -> IdemTable {
        IdemTable {
            hash,
            ..IdemTable::new(max_entries, max_bytes)
        }
    }

    /// Where the command sent with idempotency key `key` and routing key
    /// `routing` is filed.
    fn place(&self, key: IdemKey, routing: &[u8]) -> Scoped {
        #[cfg(not(test))]
        let hash = hash64;
        #[cfg(test)]
        let hash = self.hash;
        (key, hash(routing))
    }

    /// The memory the table has taken for places held by more than one
    /// routing key, counted in entries it has room for.
    #[cfg(test)]
    fn room_for_shared_places(&self) -> usize {
        self.shared.capacity() + self.shared.values().map(Vec::capacity).sum::<usize>()
    }

    /// The command sent with idempotency key `key` and routing key
    /// `routing`, if it is remembered.
    pub(crate) fn get(&self, key: IdemKey, routing: &[u8]) -> Option<&Entry> {
        let k = self.place(key, routing);
        let held = self.map.get(&k)?;
        if same(&held.key, routing) {
            return Some(held);
        }
        self.shared.get(&k)?.iter().find(|e| same(&e.key, routing))
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len() + self.sharing
    }

    /// Remembers the command sent with idempotency key `key` and routing key
    /// `routing`, recorded at `lsn`, and its reply.
    pub(crate) fn insert(&mut self, key: IdemKey, routing: &[u8], lsn: Lsn, reply: &[u8]) {
        if self.max_entries == 0 {
            return;
        }
        let k = self.place(key, routing);
        if routing.len() + reply.len() > self.max_bytes {
            // A command that can never fit is not remembered, and nothing
            // else is forgotten to make room for it. An older reply for the
            // same command would be stale, so it goes.
            if let Some(seq) = self.get(key, routing).map(|e| e.seq)
                && let Some(old) = self.take(seq, k)
            {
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
        let old = match self.map.get_mut(&k) {
            None => self.map.insert(k, entry),
            Some(held) if same(&held.key, routing) => Some(std::mem::replace(held, entry)),
            Some(_) => {
                // Another routing key with the same hash holds the place.
                let others = self.shared.entry(k).or_default();
                let old = match others.iter().position(|e| same(&e.key, routing)) {
                    Some(at) => Some(others.remove(at)),
                    None => {
                        self.sharing += 1;
                        None
                    }
                };
                // The newest insert goes last, so the oldest is first.
                others.push(entry);
                old
            }
        };
        if let Some(old) = old {
            self.bytes -= old.size();
        }
        self.order.push_back((seq, k));
        while self.len() > self.max_entries || self.bytes > self.max_bytes {
            let Some((seq, k)) = self.order.pop_front() else {
                break;
            };
            // An entry in the queue may be for a key that has since been
            // recorded again; only the current one counts.
            if let Some(e) = self.take(seq, k) {
                self.bytes -= e.size();
            }
        }
        if self.order.len() > 2 * self.max_entries + 64 {
            let (map, shared) = (&self.map, &self.shared);
            self.order
                .retain(|&(seq, k)| Self::find(map, shared, seq, k).is_some());
        }
    }

    /// The entries, oldest first, with their idempotency keys.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (IdemKey, &Entry)> {
        self.order
            .iter()
            .filter_map(|&(seq, k)| Self::find(&self.map, &self.shared, seq, k).map(|e| (k.0, e)))
    }

    /// The entry that insert `seq` made at place `k`, if it is still held.
    fn find<'a>(
        map: &'a HashMap<Scoped, Entry>,
        shared: &'a HashMap<Scoped, Vec<Entry>>,
        seq: u64,
        k: Scoped,
    ) -> Option<&'a Entry> {
        match map.get(&k) {
            Some(held) if held.seq == seq => Some(held),
            Some(_) => shared.get(&k)?.iter().find(|e| e.seq == seq),
            None => None,
        }
    }

    /// Removes and returns the entry that insert `seq` made at place `k`, if
    /// it is still held. When it held the place in `map`, the oldest of the
    /// others waiting there takes the place.
    fn take(&mut self, seq: u64, k: Scoped) -> Option<Entry> {
        let held = self.map.get_mut(&k)?;
        if held.seq == seq {
            let Some(others) = self.shared.get_mut(&k) else {
                return self.map.remove(&k);
            };
            let next = others.remove(0);
            if others.is_empty() {
                self.shared.remove(&k);
            }
            self.sharing -= 1;
            return Some(std::mem::replace(held, next));
        }
        let others = self.shared.get_mut(&k)?;
        let at = others.iter().position(|e| e.seq == seq)?;
        let gone = others.remove(at);
        if others.is_empty() {
            self.shared.remove(&k);
        }
        self.sharing -= 1;
        Some(gone)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    thread_local! {
        /// How many times the table has compared two routing keys on this
        /// thread.
        pub(super) static COMPARED: Cell<u64> = const { Cell::new(0) };
    }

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
        // The second is remembered beside the first, and each keeps its own
        // reply.
        t.insert(IdemKey(1), &two, Lsn(2), b"second");
        assert_eq!(&*t.get(IdemKey(1), &two).unwrap().reply, b"second");
        assert_eq!(&*t.get(IdemKey(1), &one).unwrap().reply, b"first");
        assert_eq!((t.len(), t.bytes), (2, 8 + 5 + 8 + 6));
    }

    /// What `t` lists, oldest first: each entry's idempotency key, routing
    /// key, position and reply.
    fn listed(t: &IdemTable) -> Vec<(u128, Vec<u8>, Lsn, Vec<u8>)> {
        t.entries()
            .map(|(k, e)| (k.0, e.key.to_vec(), e.lsn, e.reply.to_vec()))
            .collect()
    }

    /// The table a snapshot of `t` restores: its entries inserted again, in
    /// order, into a table of the same limits.
    fn restored(t: &IdemTable) -> IdemTable {
        let mut copy = IdemTable::new(t.max_entries, t.max_bytes);
        for (k, e) in t.entries() {
            copy.insert(k, &e.key, e.lsn, &e.reply);
        }
        copy
    }

    /// Checks that `t` counts what it lists, and that a snapshot of it
    /// restores the same table.
    fn consistent(t: &IdemTable) {
        assert_eq!(
            t.len(),
            t.entries().count(),
            "the table counts other than it lists"
        );
        let bytes: usize = t.entries().map(|(_, e)| e.size()).sum();
        assert_eq!(t.bytes, bytes, "the table counts other bytes than it lists");
        let copy = restored(t);
        assert_eq!(
            listed(&copy),
            listed(t),
            "a snapshot restores another table"
        );
        assert_eq!((copy.len(), copy.bytes), (t.len(), t.bytes));
        for (k, e) in t.entries() {
            let found = t.get(k, &e.key).expect("a listed entry is found");
            assert_eq!((found.lsn, &found.reply), (e.lsn, &e.reply));
        }
    }

    #[test]
    fn both_of_two_routing_keys_with_the_same_hash_are_remembered() {
        let (one, two) = colliding();
        let mut t = IdemTable::new(10, 1000);
        t.insert(IdemKey(1), &one, Lsn(1), b"first");
        t.insert(IdemKey(1), &two, Lsn(2), b"second");
        let first = t.get(IdemKey(1), &one).expect("the first is remembered");
        assert_eq!((first.lsn, &*first.reply), (Lsn(1), &b"first"[..]));
        let second = t
            .get(IdemKey(1), &two)
            .expect("the second is remembered too");
        assert_eq!((second.lsn, &*second.reply), (Lsn(2), &b"second"[..]));
        assert_eq!((t.len(), t.bytes), (2, 8 + 5 + 8 + 6));
        consistent(&t);
    }

    #[test]
    fn an_entry_costs_no_more_memory_for_routing_keys_that_can_share_a_hash() {
        // What one entry holds apart from its routing key and reply: the
        // map's key and value, and the element of the queue of the oldest.
        // It was 128 bytes on a 64-bit target while of two routing keys with
        // the same hash only the first could be remembered.
        let per_entry = size_of::<(Scoped, Entry)>() + size_of::<(u64, Scoped)>();
        if cfg!(target_pointer_width = "64") {
            assert_eq!(per_entry, 128);
        }
    }

    #[test]
    fn of_two_routing_keys_with_the_same_hash_each_is_forgotten_in_its_turn() {
        let (one, two) = colliding();

        // By count, the older first: the other is still found, and goes in
        // its turn.
        let mut t = IdemTable::new(2, 1000);
        t.insert(IdemKey(1), &one, Lsn(1), b"a");
        t.insert(IdemKey(1), &two, Lsn(2), b"b");
        t.insert(IdemKey(2), b"x", Lsn(3), b"c");
        assert!(t.get(IdemKey(1), &one).is_none());
        assert_eq!(&*t.get(IdemKey(1), &two).unwrap().reply, b"b");
        consistent(&t);
        t.insert(IdemKey(3), b"y", Lsn(4), b"d");
        assert!(t.get(IdemKey(1), &two).is_none());
        let keys: Vec<u128> = t.entries().map(|(k, _)| k.0).collect();
        assert_eq!(keys, vec![2, 3]);
        consistent(&t);

        // The first recorded again is the newer, so the second goes first.
        let mut t = IdemTable::new(2, 1000);
        t.insert(IdemKey(1), &one, Lsn(1), b"a");
        t.insert(IdemKey(1), &two, Lsn(2), b"b");
        t.insert(IdemKey(1), &one, Lsn(3), b"aa");
        assert_eq!((t.len(), t.bytes), (2, 8 + 2 + 8 + 1));
        assert_eq!(t.get(IdemKey(1), &one).unwrap().lsn, Lsn(3));
        let lsns: Vec<Lsn> = t.entries().map(|(_, e)| e.lsn).collect();
        assert_eq!(lsns, vec![Lsn(2), Lsn(3)]);
        consistent(&t);
        t.insert(IdemKey(2), b"x", Lsn(4), b"c");
        assert!(t.get(IdemKey(1), &two).is_none());
        assert_eq!(&*t.get(IdemKey(1), &one).unwrap().reply, b"aa");
        consistent(&t);

        // By bytes.
        let mut t = IdemTable::new(10, 8 + 1 + 8 + 1 + 3);
        t.insert(IdemKey(1), &one, Lsn(1), b"a");
        t.insert(IdemKey(1), &two, Lsn(2), b"b");
        t.insert(IdemKey(2), b"", Lsn(3), b"cccc");
        assert!(t.get(IdemKey(1), &one).is_none());
        assert_eq!(&*t.get(IdemKey(1), &two).unwrap().reply, b"b");
        assert_eq!((t.len(), t.bytes), (2, 8 + 1 + 4));
        consistent(&t);

        // A new reply that cannot fit takes away the old one of its own
        // command only, whichever of the two it is.
        for (gone, kept) in [(&one, &two), (&two, &one)] {
            let mut t = IdemTable::new(10, 100);
            t.insert(IdemKey(1), &one, Lsn(1), b"a");
            t.insert(IdemKey(1), &two, Lsn(2), b"b");
            t.insert(IdemKey(1), gone, Lsn(3), &[0u8; 100]);
            assert!(t.get(IdemKey(1), gone).is_none(), "no stale reply is left");
            assert!(t.get(IdemKey(1), kept).is_some());
            assert_eq!((t.len(), t.bytes), (1, 8 + 1));
            consistent(&t);
            t.insert(IdemKey(1), gone, Lsn(4), b"c");
            assert_eq!(&*t.get(IdemKey(1), gone).unwrap().reply, b"c");
            assert!(t.get(IdemKey(1), kept).is_some());
            let lsns: Vec<Lsn> = t.entries().map(|(_, e)| e.lsn).collect();
            assert_eq!(lsns.last(), Some(&Lsn(4)));
            assert_eq!(t.len(), 2);
            consistent(&t);
        }
    }

    #[test]
    fn a_log_that_decided_the_second_of_two_such_commands_again_replays_to_its_later_record() {
        // Before both could be remembered, a repeat of the second was
        // decided again and recorded. Replay takes the later record for it.
        let (one, two) = colliding();
        let mut t = IdemTable::new(10, 1000);
        t.insert(IdemKey(1), &one, Lsn(1), b"first");
        t.insert(IdemKey(1), &two, Lsn(2), b"second");
        t.insert(IdemKey(1), &two, Lsn(3), b"again");
        assert_eq!(t.len(), 2);
        let second = t.get(IdemKey(1), &two).unwrap();
        assert_eq!((second.lsn, &*second.reply), (Lsn(3), &b"again"[..]));
        let lsns: Vec<Lsn> = t.entries().map(|(_, e)| e.lsn).collect();
        assert_eq!(lsns, vec![Lsn(1), Lsn(3)]);
        consistent(&t);
    }

    #[test]
    fn a_table_of_no_entries_remembers_nothing() {
        let mut t = IdemTable::new(0, 1000);
        t.insert(IdemKey(1), b"", Lsn(1), b"a");
        assert!(t.get(IdemKey(1), b"").is_none());
    }
}
