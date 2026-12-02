//! The table of commands a partition remembers having decided.

use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;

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

/// An entry whose place is held by an older entry with another routing key.
struct Waiting {
    entry: Entry,
    /// Its idempotency key, which with its routing key is what it is found
    /// by.
    idem: IdemKey,
    /// The entries waiting at the same place inserted just before and just
    /// after it.
    older: Option<u64>,
    newer: Option<u64>,
    /// The next older entry waiting at any place that is found by the same
    /// hash.
    same_hash: Option<u64>,
}

/// The oldest and the newest of the entries waiting at one place.
struct Line {
    oldest: u64,
    newest: u64,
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
/// key. The oldest entry at a place holds it in `map`. Others with the same
/// hash under the same idempotency key, which only a client that builds them
/// can send, wait in `waiting`, each in the line of its place, oldest first,
/// so that the oldest takes the place when the one holding it goes. They are
/// found through `names`, by a hash of the idempotency key and the routing
/// key made with the seeded hasher of `map`, which no client can aim; a
/// lookup there compares the waiting entry's own routing key, so `names`
/// holds no copy of one. Each operation is then O(1) expected, however many
/// wait at one place. An entry at a place of its own costs what it did when
/// only the first routing key at a place was remembered, and a lookup looks
/// past `map` only while some entry waits.
///
/// The table is rebuilt from the log on replay, in the same order, so a
/// restart remembers what the running partition remembered. Since the oldest
/// entry at a place always holds it, the entries listed oldest first and
/// inserted again make the same table.
///
/// The queue of the oldest knows each entry by the insert that made it, not
/// by its position in the log: a snapshot may hold one command twice at the
/// same position, and then only the later insert is the entry (D479).
pub(crate) struct IdemTable {
    /// The oldest entry at each place. Made in `new` and never replaced, so
    /// the seed of its hasher, which `names` is hashed by, holds for the
    /// table's life.
    map: HashMap<Scoped, Entry>,
    /// The entries waiting behind the one holding their place, by the insert
    /// that made them.
    waiting: HashMap<u64, Waiting>,
    /// The line of entries waiting at each place where any wait.
    lines: HashMap<Scoped, Line>,
    /// The newest waiting entry found by each hash of an idempotency key and
    /// a routing key. The others with the same hash follow it by
    /// `same_hash`.
    names: HashMap<u64, u64>,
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
    /// What the tests of this module make of the hash an entry waiting behind
    /// another is found by: that hash, or one value for all, so that every
    /// such entry is found through one chain, as entries whose hashes meet
    /// are.
    #[cfg(test)]
    names_hash: fn(u64) -> u64,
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
            waiting: HashMap::new(),
            lines: HashMap::new(),
            names: HashMap::new(),
            order: VecDeque::new(),
            inserts: 0,
            bytes: 0,
            max_entries,
            max_bytes,
            #[cfg(test)]
            hash: hash64,
            #[cfg(test)]
            names_hash: std::convert::identity,
        }
    }

    /// A table that files a routing key by `hash` instead of `hash64`.
    #[cfg(test)]
    fn with_hash(max_entries: usize, max_bytes: usize, hash: fn(&[u8]) -> u64) -> IdemTable {
        IdemTable::with_hashes(max_entries, max_bytes, hash, std::convert::identity)
    }

    /// A table that files a routing key by `hash` instead of `hash64`, and
    /// finds an entry waiting behind another by what `names_hash` makes of
    /// the hash it would be found by.
    #[cfg(test)]
    fn with_hashes(
        max_entries: usize,
        max_bytes: usize,
        hash: fn(&[u8]) -> u64,
        names_hash: fn(u64) -> u64,
    ) -> IdemTable {
        IdemTable {
            hash,
            names_hash,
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
        self.waiting.capacity() + self.lines.capacity() + self.names.capacity()
    }

    /// The hash that the entry waiting for the command sent with idempotency
    /// key `key` and routing key `routing` is found by in `names`.
    fn name(&self, key: IdemKey, routing: &[u8]) -> u64 {
        #[cfg(not(test))]
        let names_hash = std::convert::identity::<u64>;
        #[cfg(test)]
        let names_hash = self.names_hash;
        names_hash(self.map.hasher().hash_one((key, routing)))
    }

    /// The command sent with idempotency key `key` and routing key
    /// `routing`, if it is remembered.
    pub(crate) fn get(&self, key: IdemKey, routing: &[u8]) -> Option<&Entry> {
        let held = self.map.get(&self.place(key, routing))?;
        if same(&held.key, routing) {
            return Some(held);
        }
        let seq = self.waiting_for(key, routing)?;
        self.waiting.get(&seq).map(|w| &w.entry)
    }

    /// The insert that made the entry waiting for the command sent with
    /// idempotency key `key` and routing key `routing`, if one waits.
    fn waiting_for(&self, key: IdemKey, routing: &[u8]) -> Option<u64> {
        if self.names.is_empty() {
            return None;
        }
        let mut next = self.names.get(&self.name(key, routing)).copied();
        while let Some(seq) = next {
            let w = self.waiting.get(&seq)?;
            if w.idem == key && same(&w.entry.key, routing) {
                return Some(seq);
            }
            next = w.same_hash;
        }
        None
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len() + self.waiting.len()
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
            if let Some(seq) = self.get(key, routing).map(|e| e.seq) {
                self.take(seq, k);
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
        match self.map.get_mut(&k) {
            None => {
                self.map.insert(k, entry);
            }
            Some(held) => {
                let mine = same(&held.key, routing);
                let held_seq = held.seq;
                if mine && (self.lines.is_empty() || !self.lines.contains_key(&k)) {
                    // The command holds its place alone.
                    let old = std::mem::replace(held, entry);
                    self.bytes -= old.size();
                } else {
                    // Another routing key with the same hash holds the place,
                    // or this one does with others waiting behind it. The
                    // command's older entry goes, and the new one, the newest
                    // at the place, waits behind the oldest.
                    let old = if mine {
                        Some(held_seq)
                    } else {
                        self.waiting_for(key, routing)
                    };
                    if let Some(old) = old {
                        self.take(old, k);
                    }
                    self.push_waiting(k, key, entry);
                }
            }
        }
        self.order.push_back((seq, k));
        while self.len() > self.max_entries || self.bytes > self.max_bytes {
            let Some((seq, k)) = self.order.pop_front() else {
                break;
            };
            // An entry in the queue may be for a key that has since been
            // recorded again; only the current one counts.
            self.take(seq, k);
        }
        if self.order.len() > 2 * self.max_entries + 64 {
            let (map, waiting) = (&self.map, &self.waiting);
            self.order
                .retain(|&(seq, k)| Self::find(map, waiting, seq, k).is_some());
        }
    }

    /// Puts `entry`, of idempotency key `key`, last in the line of those
    /// waiting at place `k`, which an older entry holds.
    fn push_waiting(&mut self, k: Scoped, key: IdemKey, entry: Entry) {
        let seq = entry.seq;
        let older = match self.lines.get_mut(&k) {
            Some(line) => {
                let older = line.newest;
                line.newest = seq;
                if let Some(w) = self.waiting.get_mut(&older) {
                    w.newer = Some(seq);
                }
                Some(older)
            }
            None => {
                self.lines.insert(
                    k,
                    Line {
                        oldest: seq,
                        newest: seq,
                    },
                );
                None
            }
        };
        let name = self.name(key, &entry.key);
        let same_hash = self.names.insert(name, seq);
        self.waiting.insert(
            seq,
            Waiting {
                entry,
                idem: key,
                older,
                newer: None,
                same_hash,
            },
        );
    }

    /// The entries, oldest first, with their idempotency keys.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (IdemKey, &Entry)> {
        self.order
            .iter()
            .filter_map(|&(seq, k)| Self::find(&self.map, &self.waiting, seq, k).map(|e| (k.0, e)))
    }

    /// The entry that insert `seq` made at place `k`, if it is still held.
    fn find<'a>(
        map: &'a HashMap<Scoped, Entry>,
        waiting: &'a HashMap<u64, Waiting>,
        seq: u64,
        k: Scoped,
    ) -> Option<&'a Entry> {
        match map.get(&k) {
            Some(held) if held.seq == seq => Some(held),
            Some(_) if !waiting.is_empty() => waiting.get(&seq).map(|w| &w.entry),
            _ => None,
        }
    }

    /// Forgets the entry that insert `seq` made at place `k`, if it is still
    /// held. When it held the place, the oldest of those waiting there takes
    /// it.
    fn take(&mut self, seq: u64, k: Scoped) {
        let Some(held) = self.map.get(&k) else {
            return;
        };
        if held.seq == seq {
            let gone = match self.oldest_waiting(k) {
                Some(next) => self.map.insert(k, next),
                None => self.map.remove(&k),
            };
            if let Some(gone) = gone {
                self.bytes -= gone.size();
            }
        } else if let Some(gone) = self.unlink(seq, k) {
            self.bytes -= gone.entry.size();
        }
    }

    /// Takes the oldest entry waiting at place `k` out of its line, if one
    /// waits there.
    fn oldest_waiting(&mut self, k: Scoped) -> Option<Entry> {
        if self.lines.is_empty() {
            return None;
        }
        let oldest = self.lines.get(&k)?.oldest;
        self.unlink(oldest, k).map(|w| w.entry)
    }

    /// Takes the entry that insert `seq` made out of the line at place `k`
    /// and out of `names`, if it waits. Each step touches only its
    /// neighbours, so it costs the same wherever in the line it is.
    fn unlink(&mut self, seq: u64, k: Scoped) -> Option<Waiting> {
        if self.waiting.is_empty() {
            return None;
        }
        let w = self.waiting.remove(&seq)?;
        if let Some(o) = w.older
            && let Some(older) = self.waiting.get_mut(&o)
        {
            older.newer = w.newer;
        }
        if let Some(n) = w.newer
            && let Some(newer) = self.waiting.get_mut(&n)
        {
            newer.older = w.older;
        }
        match (w.older, w.newer) {
            (None, None) => {
                self.lines.remove(&k);
            }
            (None, Some(n)) => {
                if let Some(line) = self.lines.get_mut(&k) {
                    line.oldest = n;
                }
            }
            (Some(o), None) => {
                if let Some(line) = self.lines.get_mut(&k) {
                    line.newest = o;
                }
            }
            (Some(_), Some(_)) => {}
        }
        // Out of the chain of those found by the same hash: it is first
        // there unless names whose hashes meet followed it.
        let name = self.name(w.idem, &w.entry.key);
        match self.names.get(&name).copied() {
            Some(first) if first == seq => match w.same_hash {
                Some(next) => {
                    self.names.insert(name, next);
                }
                None => {
                    self.names.remove(&name);
                }
            },
            Some(first) => {
                let mut at = first;
                while let Some(before) = self.waiting.get_mut(&at) {
                    match before.same_hash {
                        Some(next) if next == seq => {
                            before.same_hash = w.same_hash;
                            break;
                        }
                        Some(next) => at = next,
                        None => break,
                    }
                }
            }
            None => {}
        }
        Some(w)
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
    /// order, into a table of the same limits that files routing keys and
    /// finds waiting entries the same way.
    fn restored(t: &IdemTable) -> IdemTable {
        let mut copy = IdemTable::with_hashes(t.max_entries, t.max_bytes, t.hash, t.names_hash);
        for (k, e) in t.entries() {
            copy.insert(k, &e.key, e.lsn, &e.reply);
        }
        copy
    }

    /// Checks that `t` counts what it lists, that the oldest entry at each
    /// place holds it, and that a snapshot of it restores the same table.
    fn consistent(t: &IdemTable) {
        assert_eq!(
            t.len(),
            t.entries().count(),
            "the table counts other than it lists"
        );
        let bytes: usize = t.entries().map(|(_, e)| e.size()).sum();
        assert_eq!(t.bytes, bytes, "the table counts other bytes than it lists");
        let mut places = std::collections::HashSet::new();
        for (k, e) in t.entries() {
            let place = t.place(k, &e.key);
            if places.insert(place) {
                assert_eq!(
                    t.map.get(&place).map(|held| held.seq),
                    Some(e.seq),
                    "a place is held by an entry newer than the oldest there"
                );
            }
        }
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
        // An entry waiting behind another holds, besides its routing key and
        // reply, its element of `waiting`, of `names` and of the queue of the
        // oldest, and no copy of its routing key; a place where any wait
        // holds its line besides.
        let per_waiting =
            size_of::<(u64, Waiting)>() + size_of::<(u64, u64)>() + size_of::<(u64, Scoped)>();
        if cfg!(target_pointer_width = "64") {
            assert_eq!((per_waiting, size_of::<(Scoped, Line)>()), (192, 48));
        }
        // And nothing besides: of commands at places of their own, none takes
        // room meant for places held by more than one routing key, nor
        // compares more routing keys than one per lookup that finds one.
        let mut t = IdemTable::new(1 << 12, 1 << 20);
        let compared = || COMPARED.with(Cell::get);
        let start = compared();
        for i in 0..1000u64 {
            t.insert(IdemKey(u128::from(i % 10)), &key(i), Lsn(i), b"r");
        }
        assert_eq!((t.len(), compared() - start), (1000, 0));
        for i in 0..1000u64 {
            assert!(t.get(IdemKey(u128::from(i % 10)), &key(i)).is_some());
            assert!(t.get(IdemKey(u128::from(i % 10)), &key(i + 1000)).is_none());
        }
        assert_eq!(compared() - start, 1000);
        for i in 0..1000u64 {
            t.insert(IdemKey(u128::from(i % 10)), &key(i), Lsn(i), b"again");
        }
        assert_eq!(compared() - start, 2000);
        for i in 1000..6000u64 {
            t.insert(IdemKey(u128::from(i % 10)), &key(i), Lsn(i), b"r");
        }
        assert_eq!(t.len(), 1 << 12);
        assert_eq!(
            t.room_for_shared_places(),
            0,
            "commands at places of their own took room for shared places"
        );
    }

    /// Files every routing key at one place for its idempotency key, as
    /// routing keys built to have one hash are.
    fn one_place(_: &[u8]) -> u64 {
        7
    }

    /// The routing key numbered `i`.
    fn key(i: u64) -> [u8; 8] {
        i.to_le_bytes()
    }

    #[test]
    fn many_routing_keys_at_one_place_are_all_remembered_each_with_its_own_reply() {
        let mut t = IdemTable::with_hash(1000, 1 << 20, one_place);
        for i in 0..1000u64 {
            t.insert(IdemKey(1), &key(i), Lsn(i), &key(i + 1));
        }
        assert_eq!(t.len(), 1000);
        for i in 0..1000u64 {
            let e = t.get(IdemKey(1), &key(i)).expect("every one is remembered");
            assert_eq!((e.lsn, &*e.reply), (Lsn(i), &key(i + 1)[..]));
        }
        assert!(t.get(IdemKey(1), &key(1000)).is_none());
        assert!(t.get(IdemKey(2), &key(0)).is_none());
        consistent(&t);
    }

    #[test]
    fn when_the_entry_holding_a_place_goes_the_oldest_waiting_there_takes_it() {
        let mut t = IdemTable::with_hash(5, 1 << 20, one_place);
        for i in 0..5u64 {
            t.insert(IdemKey(1), &key(i), Lsn(i), b"r");
        }
        consistent(&t);
        for i in 0..5u64 {
            // A command elsewhere makes the table forget its oldest entry,
            // which holds the place.
            t.insert(IdemKey(2 + u128::from(i)), b"", Lsn(10 + i), b"r");
            assert!(t.get(IdemKey(1), &key(i)).is_none());
            for j in i + 1..5 {
                assert!(t.get(IdemKey(1), &key(j)).is_some(), "{j} after {i}");
            }
            consistent(&t);
        }
        assert_eq!(t.len(), 5);
    }

    #[test]
    fn an_entry_waiting_between_others_goes_alone() {
        let lsns = |t: &IdemTable| t.entries().map(|(_, e)| e.lsn.0).collect::<Vec<_>>();
        let mut t = IdemTable::with_hash(10, 1000, one_place);
        for i in 0..5u64 {
            t.insert(IdemKey(1), &key(i), Lsn(i), b"r");
        }
        // Recorded again, the one in the middle is the newest.
        t.insert(IdemKey(1), &key(2), Lsn(5), b"again");
        assert_eq!(lsns(&t), vec![0, 1, 3, 4, 5]);
        assert_eq!(&*t.get(IdemKey(1), &key(2)).unwrap().reply, b"again");
        consistent(&t);
        // A new reply that cannot fit takes away the one in the middle, and
        // nothing else.
        t.insert(IdemKey(1), &key(3), Lsn(6), &[0; 1000]);
        assert!(t.get(IdemKey(1), &key(3)).is_none());
        assert_eq!(lsns(&t), vec![0, 1, 4, 5]);
        consistent(&t);
        // The one holding the place, recorded again, is the newest, and the
        // oldest of those waiting holds the place.
        t.insert(IdemKey(1), &key(0), Lsn(7), b"later");
        assert_eq!(lsns(&t), vec![1, 4, 5, 7]);
        consistent(&t);
        // They are forgotten in that order: with the table full, each command
        // elsewhere makes it forget the oldest.
        for j in 0..6 {
            t.insert(IdemKey(100 + j), b"", Lsn(100), b"r");
        }
        let mut left = vec![1, 4, 5, 7];
        while !left.is_empty() {
            assert_eq!(lsns(&t)[..left.len()], left[..]);
            t.insert(IdemKey(200 + left.len() as u128), b"", Lsn(200), b"r");
            left.remove(0);
            assert_eq!(t.len(), 10);
            consistent(&t);
        }
        assert!((0..5).all(|i| t.get(IdemKey(1), &key(i)).is_none()));
    }

    #[test]
    fn with_every_waiting_entry_in_one_chain_each_is_found_and_goes_alone() {
        let lsns = |t: &IdemTable| t.entries().map(|(_, e)| e.lsn.0).collect::<Vec<_>>();
        // Two places, each held by one entry, and the eight waiting behind
        // them found through one chain, the newest first.
        let mut t = IdemTable::with_hashes(10, 1000, one_place, one_chain);
        for i in 0..5u64 {
            t.insert(IdemKey(1), &key(i), Lsn(i), b"r");
            t.insert(IdemKey(2), &key(i), Lsn(10 + i), b"s");
        }
        for i in 0..5u64 {
            assert_eq!(t.get(IdemKey(1), &key(i)).map(|e| e.lsn), Some(Lsn(i)));
            assert_eq!(t.get(IdemKey(2), &key(i)).map(|e| e.lsn), Some(Lsn(10 + i)));
        }
        assert!(t.get(IdemKey(1), &key(5)).is_none());
        assert!(t.get(IdemKey(3), &key(1)).is_none());
        consistent(&t);
        // Recorded again, one from the middle of the chain is the newest.
        t.insert(IdemKey(1), &key(2), Lsn(20), b"again");
        assert_eq!(lsns(&t), vec![0, 10, 1, 11, 12, 3, 13, 4, 14, 20]);
        consistent(&t);
        // The newest, at the head of the chain, goes for a reply that cannot
        // fit.
        t.insert(IdemKey(1), &key(2), Lsn(21), &[0; 1000]);
        assert!(t.get(IdemKey(1), &key(2)).is_none());
        assert_eq!(lsns(&t), vec![0, 10, 1, 11, 12, 3, 13, 4, 14]);
        consistent(&t);
        // The oldest waiting, at the end of the chain, takes its place when
        // the one holding it is recorded again.
        t.insert(IdemKey(1), &key(0), Lsn(22), b"later");
        assert_eq!(lsns(&t), vec![10, 1, 11, 12, 3, 13, 4, 14, 22]);
        consistent(&t);
        // They are forgotten in that order, each alone.
        t.insert(IdemKey(100), b"", Lsn(100), b"f");
        let mut left = vec![10, 1, 11, 12, 3, 13, 4, 14, 22];
        while !left.is_empty() {
            assert_eq!(lsns(&t)[..left.len()], left[..]);
            t.insert(IdemKey(101 + left.len() as u128), b"", Lsn(100), b"f");
            left.remove(0);
            assert_eq!(t.len(), 10);
            consistent(&t);
        }
        assert!((0..5).all(|i| t.get(IdemKey(1), &key(i)).is_none()));
        assert!((0..5).all(|i| t.get(IdemKey(2), &key(i)).is_none()));
    }

    #[test]
    fn a_waiting_entry_counts_its_routing_key_and_reply_once_and_fits_where_a_holder_would() {
        let mut t = IdemTable::with_hash(10, 1000, one_place);
        t.insert(IdemKey(1), b"abc", Lsn(1), b"r");
        assert_eq!(t.bytes, 3 + 1);
        t.insert(IdemKey(1), b"de", Lsn(2), b"s");
        assert_eq!(t.bytes, 3 + 1 + 2 + 1);
        consistent(&t);
        // When the one holding the place goes, the one that waited holds it
        // and counts what it did.
        t.insert(IdemKey(1), b"abc", Lsn(3), &[0; 1000]);
        assert!(t.get(IdemKey(1), b"abc").is_none());
        assert_eq!((t.len(), t.bytes), (1, 2 + 1));
        consistent(&t);

        // A command that fits is remembered whether it would hold its place
        // or wait: the oldest is forgotten to make room, as for any other.
        let mut t = IdemTable::with_hash(10, 20, one_place);
        t.insert(IdemKey(1), b"abcd", Lsn(1), b"rr");
        t.insert(IdemKey(1), b"efgh", Lsn(2), &[0; 13]);
        assert!(t.get(IdemKey(1), b"abcd").is_none());
        assert_eq!(t.get(IdemKey(1), b"efgh").map(|e| e.lsn), Some(Lsn(2)));
        assert_eq!((t.len(), t.bytes), (1, 4 + 13));
        consistent(&t);
    }

    /// Records command `i` of a fixed run: three idempotency keys, eleven
    /// routing keys each, all at one place per idempotency key, so commands
    /// are recorded again, wait behind others, cannot fit, and are forgotten
    /// by count and by bytes.
    fn record(t: &mut IdemTable, i: u64) {
        let len = (i * 7 % 40) as usize + if i.is_multiple_of(17) { 400 } else { 0 };
        t.insert(
            IdemKey(u128::from(i % 3)),
            &key(i % 11),
            Lsn(i),
            &vec![i as u8; len],
        );
    }

    #[test]
    fn a_table_restored_with_entries_waiting_goes_on_as_the_one_it_was_taken_from() {
        goes_on_as_restored(std::convert::identity);
    }

    #[test]
    fn a_restored_table_with_every_waiting_entry_in_one_chain_goes_on_as_the_one_taken() {
        goes_on_as_restored(one_chain);
    }

    /// Finds every entry waiting behind another through one chain, as
    /// entries whose hashes meet are found.
    fn one_chain(_: u64) -> u64 {
        9
    }

    /// Checks that a table restored from a snapshot, and one replayed from
    /// the start, go on as the table they are taken from, with snapshots
    /// taken after each twentieth of a fixed run of commands, and waiting
    /// entries found by what `names_hash` makes of their hash.
    fn goes_on_as_restored(names_hash: fn(u64) -> u64) {
        let n = 300;
        for cut in (0..n).step_by(20) {
            let mut original = IdemTable::with_hashes(12, 400, one_place, names_hash);
            for i in 0..cut {
                record(&mut original, i);
            }
            consistent(&original);
            let mut copy = restored(&original);
            let mut replayed = IdemTable::with_hashes(12, 400, one_place, names_hash);
            for i in 0..n {
                if i >= cut {
                    record(&mut original, i);
                    record(&mut copy, i);
                }
                record(&mut replayed, i);
                if i >= cut {
                    assert_eq!(listed(&copy), listed(&original), "after {i}, from {cut}");
                    assert_eq!(listed(&replayed), listed(&original), "after {i}");
                    assert_eq!(
                        (copy.len(), copy.bytes, replayed.bytes),
                        (original.len(), original.bytes, original.bytes)
                    );
                }
            }
            consistent(&original);
        }
    }

    #[test]
    fn with_many_routing_keys_at_one_place_no_operation_compares_more_keys() {
        // The routing keys compared, on average, by an insert, a lookup that
        // finds, a lookup that does not, a command recorded again, and an
        // insert elsewhere that makes the table forget, with `n` at one place.
        fn per_operation(n: u64) -> [u64; 5] {
            let compared = || COMPARED.with(Cell::get);
            let mut t = IdemTable::with_hash(n as usize, usize::MAX, one_place);
            let mut counts = [compared(); 6];
            for i in 0..n {
                t.insert(IdemKey(1), &key(i), Lsn(i), b"r");
            }
            counts[1] = compared();
            for i in 0..n {
                assert!(t.get(IdemKey(1), &key(i)).is_some());
            }
            counts[2] = compared();
            for i in n..2 * n {
                assert!(t.get(IdemKey(1), &key(i)).is_none());
            }
            counts[3] = compared();
            for i in 0..n {
                t.insert(IdemKey(1), &key(i), Lsn(n + i), b"again");
            }
            counts[4] = compared();
            for i in 0..n {
                t.insert(IdemKey(2 + u128::from(i)), b"", Lsn(2 * n + i), b"r");
            }
            counts[5] = compared();
            assert!((0..n).all(|i| t.get(IdemKey(1), &key(i)).is_none()));
            std::array::from_fn(|op| (counts[op + 1] - counts[op]) / n)
        }
        let few = per_operation(4);
        let many = per_operation(2048);
        for (op, (few, many)) in few.into_iter().zip(many).enumerate() {
            assert!(
                many <= 4,
                "operation {op} compares {many} routing keys with 2048 at one place, {few} with 4"
            );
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
