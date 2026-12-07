//! The dynamic table, and lookups in the static one.

use std::collections::VecDeque;

use bytes::Bytes;

use super::FIELD_OVERHEAD;
use super::static_table::STATIC_TABLE;

/// The number of entries in the static table.
pub(crate) const STATIC_LEN: usize = STATIC_TABLE.len();

/// The size of a field as tables and header lists count it.
pub(crate) fn field_size(name: &[u8], value: &[u8]) -> usize {
    name.len()
        .saturating_add(value.len())
        .saturating_add(FIELD_OVERHEAD)
}

/// The static table entry with the given index, which starts at one.
pub(crate) fn static_entry(index: usize) -> Option<(&'static [u8], &'static [u8])> {
    STATIC_TABLE.get(index.checked_sub(1)?).copied()
}

/// What the static table holds for a field.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum StaticMatch {
    /// An entry with this index has the name and the value.
    Field(usize),
    /// The entry with this index has the name; none has the value too.
    Name(usize),
    /// No entry has the name.
    None,
}

const fn bytes_gt(a: &[u8], b: &[u8]) -> bool {
    let min = if a.len() < b.len() { a.len() } else { b.len() };
    let mut i = 0;
    while i < min {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
        i += 1;
    }
    a.len() > b.len()
}

const fn sort_static_by_name() -> [u8; STATIC_LEN] {
    assert!(STATIC_LEN <= u8::MAX as usize);
    let mut order = [0u8; STATIC_LEN];
    let mut i = 0;
    while i < STATIC_LEN {
        order[i] = i as u8;
        i += 1;
    }
    // Stable insertion sort keeps equal-name entries in ascending static-table
    // index order so lookups always return the lowest index.
    let mut i = 1;
    while i < STATIC_LEN {
        let key = order[i];
        let key_name = STATIC_TABLE[key as usize].0;
        let mut j = i;
        while j > 0 && bytes_gt(STATIC_TABLE[order[j - 1] as usize].0, key_name) {
            order[j] = order[j - 1];
            j -= 1;
        }
        order[j] = key;
        i += 1;
    }
    order
}

/// Zero-based indices into [`STATIC_TABLE`] sorted by field name, breaking
/// ties by ascending static-table index.
const STATIC_BY_NAME: [u8; STATIC_LEN] = sort_static_by_name();

/// Looks a field up in the static table. Of several entries with the name,
/// the one with the lowest index is reported.
pub(crate) fn static_match(name: &[u8], value: &[u8]) -> StaticMatch {
    let start = STATIC_BY_NAME.partition_point(|&idx| STATIC_TABLE[idx as usize].0 < name);
    let mut found = StaticMatch::None;
    for &idx in &STATIC_BY_NAME[start..] {
        let i = idx as usize;
        let (entry_name, entry_value) = STATIC_TABLE[i];
        if entry_name != name {
            break;
        }
        if entry_value == value {
            return StaticMatch::Field(i + 1);
        }
        if found == StaticMatch::None {
            found = StaticMatch::Name(i + 1);
        }
    }
    found
}

/// The dynamic table: the fields a peer chose to remember, newest first.
#[derive(Debug)]
pub(crate) struct DynamicTable {
    entries: VecDeque<(Bytes, Bytes)>,
    size: usize,
    max_size: usize,
}

impl DynamicTable {
    /// An empty table that may grow to `max_size`.
    pub(crate) fn new(max_size: usize) -> DynamicTable {
        DynamicTable {
            entries: VecDeque::new(),
            size: 0,
            max_size,
        }
    }

    /// The size of the entries, as RFC 7541 section 4.1 counts it.
    pub(crate) fn size(&self) -> usize {
        self.size
    }

    /// The size the table may grow to.
    pub(crate) fn max_size(&self) -> usize {
        self.max_size
    }

    /// The entry at `position`, where zero is the newest.
    pub(crate) fn get(&self, position: usize) -> Option<&(Bytes, Bytes)> {
        self.entries.get(position)
    }

    /// The entries, newest first.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &(Bytes, Bytes)> {
        self.entries.iter()
    }

    /// Changes the size the table may grow to, dropping the oldest entries
    /// until the rest fit.
    pub(crate) fn set_max_size(&mut self, max_size: usize) {
        self.max_size = max_size;
        self.evict(0);
    }

    /// Adds an entry, dropping the oldest ones to make room. An entry larger
    /// than the whole table empties it and is not added.
    pub(crate) fn insert(&mut self, name: Bytes, value: Bytes) {
        let size = field_size(&name, &value);
        if size > self.max_size {
            self.entries.clear();
            self.size = 0;
            return;
        }
        self.evict(size);
        self.entries.push_front((name, value));
        self.size += size;
    }

    /// Drops the oldest entries until `room` more octets fit.
    fn evict(&mut self, room: usize) {
        while self.size.saturating_add(room) > self.max_size {
            match self.entries.pop_back() {
                Some((name, value)) => self.size -= field_size(&name, &value),
                None => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &'static str, value: &'static str) -> (Bytes, Bytes) {
        (
            Bytes::from_static(name.as_bytes()),
            Bytes::from_static(value.as_bytes()),
        )
    }

    fn names(table: &DynamicTable) -> Vec<&[u8]> {
        table.iter().map(|(name, _)| &name[..]).collect()
    }

    #[test]
    fn the_static_table_is_indexed_from_one() {
        assert_eq!(STATIC_LEN, 61);
        assert_eq!(static_entry(0), None);
        assert_eq!(static_entry(1), Some((&b":authority"[..], &b""[..])));
        assert_eq!(static_entry(2), Some((&b":method"[..], &b"GET"[..])));
        assert_eq!(static_entry(61), Some((&b"www-authenticate"[..], &b""[..])));
        assert_eq!(static_entry(62), None);
        assert_eq!(static_entry(usize::MAX), None);
    }

    #[test]
    fn static_lookups_prefer_a_whole_field_and_the_lowest_index() {
        assert_eq!(static_match(b":method", b"GET"), StaticMatch::Field(2));
        assert_eq!(static_match(b":method", b"POST"), StaticMatch::Field(3));
        assert_eq!(static_match(b":method", b"PUT"), StaticMatch::Name(2));
        assert_eq!(static_match(b":status", b"500"), StaticMatch::Field(14));
        assert_eq!(static_match(b":status", b"201"), StaticMatch::Name(8));
        assert_eq!(
            static_match(b"accept-encoding", b"gzip, deflate"),
            StaticMatch::Field(16)
        );
        assert_eq!(static_match(b"cookie", b""), StaticMatch::Field(32));
        assert_eq!(static_match(b"cookie", b"a=b"), StaticMatch::Name(32));
        assert_eq!(static_match(b"x-custom", b""), StaticMatch::None);
        assert_eq!(static_match(b"", b""), StaticMatch::None);
    }

    #[test]
    fn every_static_entry_finds_itself() {
        for index in 1..=STATIC_LEN {
            let (name, value) = static_entry(index).unwrap();
            assert_eq!(static_match(name, value), StaticMatch::Field(index));
        }
    }

    #[test]
    fn entries_are_evicted_oldest_first() {
        let mut table = DynamicTable::new(100);
        let (name, value) = entry("aaaa", "1111");
        table.insert(name, value);
        assert_eq!(table.size(), 40);
        let (name, value) = entry("bbbb", "2222");
        table.insert(name, value);
        assert_eq!(table.size(), 80);
        let (name, value) = entry("cccc", "3333");
        table.insert(name, value);
        assert_eq!(table.size(), 80);
        assert_eq!(names(&table), [&b"cccc"[..], b"bbbb"]);
        assert_eq!(table.get(0).unwrap().1, "3333");
        assert_eq!(table.get(1).unwrap().1, "2222");
        assert!(table.get(2).is_none());
    }

    #[test]
    fn an_entry_that_fits_exactly_is_kept() {
        let mut table = DynamicTable::new(40);
        let (name, value) = entry("aaaa", "1111");
        table.insert(name, value);
        assert_eq!((table.size(), table.iter().count()), (40, 1));
    }

    #[test]
    fn an_entry_larger_than_the_table_empties_it() {
        let mut table = DynamicTable::new(50);
        let (name, value) = entry("aaaa", "1111");
        table.insert(name, value);
        let (name, value) = entry("bbbbbbbbbb", "2222222222");
        table.insert(name, value);
        assert_eq!((table.size(), table.iter().count()), (0, 0));
    }

    #[test]
    fn shrinking_evicts_and_growing_does_not_restore() {
        let mut table = DynamicTable::new(200);
        for (name, value) in [entry("a", "1"), entry("b", "2"), entry("c", "3")] {
            table.insert(name, value);
        }
        assert_eq!(table.size(), 102);
        table.set_max_size(70);
        assert_eq!((table.size(), table.max_size()), (68, 70));
        assert_eq!(names(&table), [&b"c"[..], b"b"]);
        table.set_max_size(0);
        assert_eq!((table.size(), table.iter().count()), (0, 0));
        table.set_max_size(200);
        assert_eq!((table.size(), table.iter().count()), (0, 0));
        let (name, value) = entry("d", "4");
        table.insert(name, value);
        assert_eq!(table.size(), 34);
    }

    #[test]
    fn binary_search_static_match_agrees_with_linear_scan() {
        fn linear(name: &[u8], value: &[u8]) -> StaticMatch {
            let mut found = StaticMatch::None;
            for (i, (n, v)) in STATIC_TABLE.iter().enumerate() {
                if *n != name {
                    continue;
                }
                if *v == value {
                    return StaticMatch::Field(i + 1);
                }
                if found == StaticMatch::None {
                    found = StaticMatch::Name(i + 1);
                }
            }
            found
        }

        // Verify sorted order and ascending index tie-breaking.
        for pair in STATIC_BY_NAME.windows(2) {
            let a = pair[0] as usize;
            let b = pair[1] as usize;
            assert!(
                (STATIC_TABLE[a].0, a) < (STATIC_TABLE[b].0, b),
                "STATIC_BY_NAME out of order at ({a}, {b})"
            );
        }

        for &(name, value) in &STATIC_TABLE {
            assert_eq!(static_match(name, value), linear(name, value));
            assert_eq!(static_match(name, b""), linear(name, b""));
            assert_eq!(
                static_match(name, b"no-such-value"),
                linear(name, b"no-such-value")
            );
        }
        for probe in [
            &b""[..],
            b":",
            b":authority",
            b":status",
            b"accept",
            b"accept-charset",
            b"accept-encoding",
            b"accept-ranges",
            b"accept-z",
            b"www-authenticate",
            b"www-authenticate-extra",
            b"x-custom",
            b"zzz",
        ] {
            assert_eq!(static_match(probe, b""), linear(probe, b""));
            assert_eq!(static_match(probe, b"200"), linear(probe, b"200"));
        }
    }
}
