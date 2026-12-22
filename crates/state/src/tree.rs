//! An ordered tree of bytes whose nodes are shared by reference count and
//! copied the first time they are written after a snapshot.
//!
//! A snapshot is a clone of the root: one reference count. A write copies
//! the nodes on its path that a snapshot still shares, and only those, so
//! writes between two snapshots copy each node at most once.
//!
//! A node is one allocation holding what a search reads in it: a prefix all
//! its keys have, each key's next eight bytes after it as a number (its
//! head), and an inner node's children. A search compares heads in the node
//! and reads a key's own bytes only where two heads are equal, and once at
//! the leaf for the key it finds; so a walk from the root waits on about one
//! line of memory a level, where a binary search over keys held apart from
//! the node waits on one a step.
//!
//! A leaf holds its keys and its short values in one buffer of bytes, so
//! copying a leaf is copying the node and that buffer, and no reference
//! count is touched for them. A value longer than [`SHORT`] bytes is a
//! shared buffer of its own, so copying a leaf never copies a long value.
//! An inner node holds its separators in one buffer the same way.
//!
//! Copying an inner node raises a reference count in each child, and
//! freeing one lowers them: a locked operation each, on a line of memory of
//! each child. The counts are read first, all together, so that the locked
//! operations find their lines in the cache instead of waiting on memory one
//! after another.
//!
//! Each node and each long value is stamped with the version it was
//! written for, which the store's [`Ledger`] gives: eight bytes of the
//! node, and eight of a long value's entry in its leaf. A write stamps
//! every node it writes. The tree tells the ledger each node it copies and
//! each node or long value it lets go that a version still holds, with its
//! stamp, and the ledger counts it to the versions that keep it. A node is
//! counted by its own size, about: the node, its bytes as long as they
//! are, and its counts; a long value by its length and its counts.

use std::cmp::Ordering;
use std::ops::{Bound, Range};
use std::sync::Arc;

use zr_base::SmallBytes;
use zr_core::KeyRange;

use crate::ledger::Ledger;

/// The most entries of a leaf, and children of an inner node.
const MAX: usize = 32;

/// A node with fewer than this is merged with a neighbour when the two fit
/// in one.
const MIN: usize = MAX / 4;

/// The longest value held in a leaf's own bytes.
const SHORT: usize = 64;

/// The mark, in where an entry ends, of a long value: the entry then holds
/// the index of the value in [`Leaf::long`], four bytes, and the stamp of
/// the version the value was written for, eight, little-endian.
const LONG: u32 = 1 << 31;

/// What a long value's entry holds after its key.
const LONG_HELD: usize = 12;

/// The room a copy of a leaf keeps for one more entry, since a copy is made
/// to be written.
const ROOM: usize = 2 * SHORT;

/// The bytes of a node's prefix held in the node; a longer prefix is
/// compared past them against the node's first key.
const PREFIX: usize = 22;

/// A prefix every key of a node has.
#[derive(Clone, Copy, Default)]
struct Prefix {
    /// Its length.
    len: u16,
    /// Its first bytes, up to [`PREFIX`].
    bytes: [u8; PREFIX],
}

impl Prefix {
    /// The prefix `a` and `b` have in common, which every key between them
    /// has.
    fn of(a: &[u8], b: &[u8]) -> Prefix {
        let len = a.iter().zip(b).take_while(|(x, y)| x == y).count();
        let mut bytes = [0; PREFIX];
        let held = len.min(PREFIX);
        bytes[..held].copy_from_slice(&a[..held]);
        Prefix {
            len: u16::try_from(len).expect("a key is shorter than 64 KiB"),
            bytes,
        }
    }

    /// The eight bytes of `key` after the prefix, which `key` has, as a
    /// number that orders as the keys do. A key that ends sooner is padded
    /// with zeros, so two keys may have one head and differ.
    fn head(&self, key: &[u8]) -> u64 {
        let rest = &key[self.len as usize..];
        let n = rest.len().min(8);
        let mut eight = [0; 8];
        eight[..n].copy_from_slice(&rest[..n]);
        u64::from_be_bytes(eight)
    }
}

/// The keys of a node, in order, with a prefix they all have and their
/// heads.
trait Sorted {
    fn prefix(&self) -> &Prefix;

    /// The heads of its keys, one a key.
    fn heads(&self) -> &[u64];

    /// Key `i`'s bytes.
    fn key(&self, i: usize) -> &[u8];

    /// Where `key` stands against the keys: `Equal` if it has their prefix.
    /// A prefix longer than the node holds is compared past what it holds
    /// against the first key.
    fn place(&self, key: &[u8]) -> Ordering {
        let prefix = self.prefix();
        let len = prefix.len as usize;
        let held = len.min(PREFIX);
        let n = key.len().min(held);
        match key[..n].cmp(&prefix.bytes[..n]) {
            Ordering::Equal if n < held => return Ordering::Less,
            Ordering::Equal if len == held => return Ordering::Equal,
            Ordering::Equal => {}
            other => return other,
        }
        // `key` holds at least `PREFIX` bytes, all of the prefix's first.
        let m = key.len().min(len);
        #[cfg(test)]
        tally::probe();
        match key[PREFIX..m].cmp(&self.key(0)[PREFIX..m]) {
            Ordering::Equal if m < len => Ordering::Less,
            other => other,
        }
    }

    /// Where `key` is among the keys, or where it would go.
    fn find(&self, key: &[u8]) -> Result<usize, usize> {
        let heads = self.heads();
        match self.place(key) {
            Ordering::Less => return Err(0),
            Ordering::Greater => return Err(heads.len()),
            Ordering::Equal => {}
        }
        let h = self.prefix().head(key);
        // The heads are in order: the number below `h` is where it would
        // go, and only keys of an equal head are read.
        let mut i = heads.iter().filter(|&&x| x < h).count();
        while i < heads.len() && heads[i] == h {
            #[cfg(test)]
            tally::probe();
            match self.key(i).cmp(key) {
                Ordering::Less => i += 1,
                Ordering::Equal => return Ok(i),
                Ordering::Greater => break,
            }
        }
        Err(i)
    }

    /// How many keys are below `key`, or at most `key` with `or_equal`.
    fn rank(&self, key: &[u8], or_equal: bool) -> usize {
        match self.find(key) {
            Ok(i) if or_equal => i + 1,
            Ok(i) | Err(i) => i,
        }
    }
}

/// The entries of a leaf, in the order of their keys.
struct Leaf {
    /// The stamp of the version it was written for.
    birth: u64,
    len: usize,
    prefix: Prefix,
    heads: [u64; MAX + 1],
    /// For each entry: where its key ends in `bytes`, and where the entry
    /// ends, marked [`LONG`] if its value is long.
    ends: [[u32; 2]; MAX + 1],
    /// Each entry's key, then its value or the index of its long value,
    /// from where the entry before it ends.
    bytes: Vec<u8>,
    /// The long values, in no order.
    long: Vec<Arc<[u8]>>,
}

/// What an entry holds after its key.
enum Held<'a> {
    /// A short value.
    Short(&'a [u8]),
    /// The index of a long value, and its stamp.
    Long([u8; LONG_HELD]),
}

impl Held<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            Held::Short(v) => v,
            Held::Long(at) => at,
        }
    }

    fn mark(&self) -> u32 {
        match self {
            Held::Short(_) => 0,
            Held::Long(_) => LONG,
        }
    }
}

/// A value on its way into a leaf.
enum Value<'a> {
    /// A short value of another leaf.
    Short(&'a [u8]),
    /// A value written now, for the version stamped with the number: held
    /// in the leaf's bytes if it is short, else copied into a buffer of its
    /// own, which takes the stamp.
    New(&'a [u8], u64),
    /// A long value's buffer, shared, and its stamp.
    Long(Arc<[u8]>, u64),
}

impl Clone for Leaf {
    fn clone(&self) -> Leaf {
        let mut bytes = Vec::with_capacity(self.bytes.len() + ROOM);
        bytes.extend_from_slice(&self.bytes);
        Leaf {
            birth: self.birth,
            len: self.len,
            prefix: self.prefix,
            heads: self.heads,
            ends: self.ends,
            bytes,
            long: self.long.clone(),
        }
    }
}

/// The bytes a reference-counted allocation takes beyond what it holds: its
/// two counts.
const COUNTS: usize = 2 * std::mem::size_of::<usize>();

/// The bytes of a long value, about.
fn long_size(value: &Arc<[u8]>) -> u64 {
    (COUNTS + value.len()) as u64
}

/// Counts a long value stamped `birth` that a leaf of the newest tree lets
/// go, if a version still holds it.
fn let_go_long(value: &Arc<[u8]>, birth: u64, ledger: &mut Ledger) {
    if Arc::strong_count(value) > 1 {
        ledger.charge(birth, long_size(value));
    }
}

/// The index a long value's entry holds.
fn index(held: &[u8]) -> usize {
    let mut four = [0; 4];
    four.copy_from_slice(&held[..4]);
    u32::from_le_bytes(four) as usize
}

/// The stamp a long value's entry holds.
fn born(held: &[u8]) -> u64 {
    let mut eight = [0; 8];
    eight.copy_from_slice(&held[4..LONG_HELD]);
    u64::from_le_bytes(eight)
}

/// A place in a leaf's bytes, as its ends hold it.
fn offset(n: usize) -> u32 {
    u32::try_from(n)
        .ok()
        .filter(|n| n & LONG == 0)
        .expect("a leaf holds less than 2 GiB")
}

impl Sorted for Leaf {
    fn prefix(&self) -> &Prefix {
        &self.prefix
    }

    fn heads(&self) -> &[u64] {
        &self.heads[..self.len]
    }

    fn key(&self, i: usize) -> &[u8] {
        &self.bytes[self.start(i)..self.ends[i][0] as usize]
    }
}

impl Leaf {
    /// An empty leaf whose bytes have room for `room`, written for the
    /// version stamped `birth`.
    fn with_room(room: usize, birth: u64) -> Leaf {
        Leaf {
            birth,
            len: 0,
            prefix: Prefix::default(),
            heads: [0; MAX + 1],
            ends: [[0; 2]; MAX + 1],
            bytes: Vec::with_capacity(room),
            long: Vec::new(),
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    /// Where entry `i` starts in `bytes`; at `len`, where the last ends.
    fn start(&self, i: usize) -> usize {
        match i {
            0 => 0,
            _ => (self.ends[i - 1][1] & !LONG) as usize,
        }
    }

    /// What entry `i` holds after its key, and whether that is the index of
    /// a long value.
    fn held(&self, i: usize) -> (&[u8], bool) {
        let [key_end, end] = self.ends[i];
        let held = &self.bytes[key_end as usize..(end & !LONG) as usize];
        (held, end & LONG != 0)
    }

    fn val(&self, i: usize) -> &[u8] {
        match self.held(i) {
            (held, false) => held,
            (held, true) => &self.long[index(held)],
        }
    }

    /// Entry `i`'s value, to be put in another leaf.
    fn value(&self, i: usize) -> Value<'_> {
        match self.held(i) {
            (held, false) => Value::Short(held),
            (held, true) => Value::Long(Arc::clone(&self.long[index(held)]), born(held)),
        }
    }

    /// Each long value, with its stamp.
    fn longs(&self) -> impl Iterator<Item = (&Arc<[u8]>, u64)> {
        (0..self.len).filter_map(|i| match self.held(i) {
            (held, true) => Some((&self.long[index(held)], born(held))),
            (_, false) => None,
        })
    }

    /// The bytes of the keys and values of the entries in `range`.
    fn weight(&self, range: Range<usize>) -> usize {
        range.map(|i| self.key(i).len() + self.val(i).len()).sum()
    }

    /// The prefix of its first and last keys, and every head again.
    fn reprefix(&mut self) {
        self.prefix = match self.len {
            0 => Prefix::default(),
            n => Prefix::of(self.key(0), self.key(n - 1)),
        };
        let mut heads = [0; MAX + 1];
        for (i, head) in heads.iter_mut().enumerate().take(self.len) {
            *head = self.prefix.head(self.key(i));
        }
        self.heads = heads;
    }

    /// Takes `value` in: what its entry holds for it, the value itself if
    /// it is short, else the index of its buffer, now among the long values.
    fn hold<'a>(&mut self, value: Value<'a>) -> Held<'a> {
        let (buffer, birth) = match value {
            Value::Short(v) => return Held::Short(v),
            Value::New(v, _) if v.len() <= SHORT => return Held::Short(v),
            Value::New(v, birth) => (Arc::from(v), birth),
            Value::Long(buffer, birth) => (buffer, birth),
        };
        let mut held = [0; LONG_HELD];
        held[..4].copy_from_slice(&offset(self.long.len()).to_le_bytes());
        held[4..].copy_from_slice(&birth.to_le_bytes());
        self.long.push(buffer);
        Held::Long(held)
    }

    /// Moves the ends of the entries from `i` on by `by` bytes, forward or
    /// back.
    fn shift(&mut self, i: usize, by: u32, forward: bool) {
        for end in &mut self.ends[i..self.len] {
            if forward {
                end[0] += by;
                end[1] += by;
            } else {
                end[0] -= by;
                end[1] -= by;
            }
        }
    }

    /// Puts an entry at `i`, before the one there now. A leaf may hold one
    /// entry more than [`MAX`] until it is split.
    fn insert(&mut self, i: usize, key: &[u8], value: Value<'_>) {
        if self.len == 0 {
            self.prefix = Prefix::default();
        }
        let fits = self.place(key) == Ordering::Equal;
        let held = self.hold(value);
        let piece = held.bytes();
        let at = self.start(i);
        let add = key.len() + piece.len();
        let old = self.bytes.len();
        let total = offset(old + add) as usize;
        self.bytes.resize(total, 0);
        self.bytes.copy_within(at..old, at + add);
        self.bytes[at..at + key.len()].copy_from_slice(key);
        self.bytes[at + key.len()..at + add].copy_from_slice(piece);
        let n = self.len;
        self.ends.copy_within(i..n, i + 1);
        self.heads.copy_within(i..n, i + 1);
        self.len = n + 1;
        // The marks stay clear of the sums: every place is below 2 GiB.
        self.shift(i + 1, offset(add), true);
        self.ends[i] = [offset(at + key.len()), offset(at + add) | held.mark()];
        if fits {
            self.heads[i] = self.prefix.head(key);
        } else {
            self.reprefix();
        }
    }

    /// Puts an entry after the last.
    fn push(&mut self, key: &[u8], value: Value<'_>) {
        self.insert(self.len, key, value);
    }

    /// Puts `value` in place of entry `i`'s. Returns the length of the
    /// value it replaced; counts the long value it let go, if a version
    /// still holds it.
    fn set(&mut self, i: usize, value: &[u8], ledger: &mut Ledger) -> usize {
        let old = self.val(i).len();
        let [key_end, end] = self.ends[i];
        let (from, to) = (key_end as usize, (end & !LONG) as usize);
        if end & LONG != 0 {
            let at = index(&self.bytes[from..to]);
            let birth = born(&self.bytes[from..to]);
            if value.len() > SHORT {
                // A long value in place of a long value: the entry keeps
                // its index, and takes the new value's stamp.
                let gone = std::mem::replace(&mut self.long[at], Arc::from(value));
                let_go_long(&gone, birth, ledger);
                self.bytes[from + 4..to].copy_from_slice(&ledger.now().to_le_bytes());
                return old;
            }
            self.drop_long(at, birth, ledger);
        } else if value.len() == to - from {
            // A value of the same length, as a counter's lanes are: in
            // place.
            self.bytes[from..to].copy_from_slice(value);
            return old;
        }
        let held = self.hold(Value::New(value, ledger.now()));
        let piece = held.bytes();
        let total = offset(self.bytes.len() - (to - from) + piece.len());
        let now = from + piece.len();
        self.bytes.splice(from..to, piece.iter().copied());
        debug_assert_eq!(self.bytes.len(), total as usize);
        self.ends[i][1] = offset(now) | held.mark();
        if now >= to {
            self.shift(i + 1, offset(now - to), true);
        } else {
            self.shift(i + 1, offset(to - now), false);
        }
        old
    }

    /// Takes entry `i` out.
    fn remove(&mut self, i: usize, ledger: &mut Ledger) {
        let (from, to) = (self.start(i), self.start(i + 1));
        let (held, long) = self.held(i);
        if long {
            let (gone, birth) = (index(held), born(held));
            self.drop_long(gone, birth, ledger);
        }
        self.bytes.drain(from..to);
        let n = self.len;
        self.ends.copy_within(i + 1..n, i);
        self.heads.copy_within(i + 1..n, i);
        self.len = n - 1;
        self.shift(i, offset(to - from), false);
        if self.len == 0 {
            self.prefix = Prefix::default();
        }
    }

    /// Lets long value `gone`, stamped `birth`, go: the last long value
    /// takes its index.
    fn drop_long(&mut self, gone: usize, birth: u64, ledger: &mut Ledger) {
        let last = self.long.len() - 1;
        let value = self.long.swap_remove(gone);
        let_go_long(&value, birth, ledger);
        drop(value);
        if gone == last {
            return;
        }
        for j in 0..self.len {
            let [key_end, end] = self.ends[j];
            if end & LONG == 0 {
                continue;
            }
            let held = key_end as usize..(end & !LONG) as usize;
            if index(&self.bytes[held.clone()]) == last {
                self.bytes[held.start..held.start + 4].copy_from_slice(&offset(gone).to_le_bytes());
                return;
            }
        }
        unreachable!("every long value is held by an entry");
    }

    /// Takes the entries from `lo` to `hi` out.
    fn drain(&mut self, lo: usize, hi: usize, ledger: &mut Ledger) {
        for i in (lo..hi).rev() {
            self.remove(i, ledger);
        }
    }

    /// The entries in `range`, in a leaf of their own, of its stamp.
    fn copy_of(&self, range: Range<usize>) -> Leaf {
        let room = self.start(range.end) - self.start(range.start) + ROOM;
        let mut leaf = Leaf::with_room(room, self.birth);
        for i in range {
            leaf.push(self.key(i), self.value(i));
        }
        leaf.reprefix();
        leaf
    }

    /// Splits the leaf at entry `at`: it keeps the entries before, and
    /// returns the rest.
    fn split_off(&mut self, at: usize) -> Leaf {
        let right = self.copy_of(at..self.len);
        *self = self.copy_of(0..at);
        right
    }

    /// Takes every entry of `right`, whose keys all follow its own.
    fn extend(&mut self, right: &Leaf) {
        for i in 0..right.len {
            self.push(right.key(i), right.value(i));
        }
        self.reprefix();
    }
}

/// An inner node: its children, and the separators between them.
struct Inner {
    /// The stamp of the version it was written for.
    birth: u64,
    /// Its children. An inner node may hold one more than [`MAX`] until it
    /// is split.
    len: usize,
    prefix: Prefix,
    /// The separators' heads, `len - 1` of them.
    heads: [u64; MAX],
    /// Where each separator ends in `seps`.
    ends: [u32; MAX],
    /// `kids[..len]`, each `Some`. Separator `i` is at most every key of
    /// `kids[i + 1]` and above every key of `kids[i]`.
    kids: [Option<Arc<Node>>; MAX + 1],
    /// The separators' bytes, one after another.
    seps: Vec<u8>,
}

/// Reads each child's count, all of them before any is changed: the lines
/// come in together, and the locked operations that follow find them in the
/// cache instead of waiting on memory one after another.
fn touch(kids: &[Option<Arc<Node>>]) {
    let mut sum = 0;
    for kid in kids.iter().flatten() {
        sum += Arc::strong_count(kid);
    }
    std::hint::black_box(sum);
    #[cfg(test)]
    tally::touched(kids.len());
}

impl Clone for Inner {
    fn clone(&self) -> Inner {
        touch(&self.kids[..self.len]);
        let mut seps = Vec::with_capacity(self.seps.len() + ROOM);
        seps.extend_from_slice(&self.seps);
        Inner {
            birth: self.birth,
            len: self.len,
            prefix: self.prefix,
            heads: self.heads,
            ends: self.ends,
            kids: self.kids.clone(),
            seps,
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        touch(&self.kids[..self.len]);
    }
}

impl Sorted for Inner {
    fn prefix(&self) -> &Prefix {
        &self.prefix
    }

    fn heads(&self) -> &[u64] {
        &self.heads[..self.len.saturating_sub(1)]
    }

    fn key(&self, i: usize) -> &[u8] {
        &self.seps[self.sep_start(i)..self.ends[i] as usize]
    }
}

impl Inner {
    /// A node over `left` and `right`, separated by `sep`, written for the
    /// version stamped `birth`.
    fn pair(left: Arc<Node>, sep: &[u8], right: Arc<Node>, birth: u64) -> Inner {
        let mut inner = Inner {
            birth,
            len: 2,
            prefix: Prefix::default(),
            heads: [0; MAX],
            ends: [0; MAX],
            kids: [const { None }; MAX + 1],
            seps: sep.to_vec(),
        };
        inner.ends[0] = offset(sep.len());
        inner.kids[0] = Some(left);
        inner.kids[1] = Some(right);
        inner.reprefix();
        inner
    }

    /// Where separator `i` starts in `seps`.
    fn sep_start(&self, i: usize) -> usize {
        match i {
            0 => 0,
            _ => self.ends[i - 1] as usize,
        }
    }

    fn kid(&self, i: usize) -> &Arc<Node> {
        self.kids[i].as_ref().expect("a child")
    }

    fn kid_mut(&mut self, i: usize) -> &mut Arc<Node> {
        self.kids[i].as_mut().expect("a child")
    }

    /// The child `key` is under.
    fn child(&self, key: &[u8]) -> usize {
        self.rank(key, true)
    }

    /// The prefix of its first and last separators, and every head again.
    fn reprefix(&mut self) {
        let seps = self.len.saturating_sub(1);
        self.prefix = match seps {
            0 => Prefix::default(),
            n => Prefix::of(self.key(0), self.key(n - 1)),
        };
        let mut heads = [0; MAX];
        for (i, head) in heads.iter_mut().enumerate().take(seps) {
            *head = self.prefix.head(self.key(i));
        }
        self.heads = heads;
    }

    /// Puts `sep` at separator `i` and `kid` after it, at child `i + 1`.
    fn insert(&mut self, i: usize, sep: &[u8], kid: Arc<Node>) {
        let seps = self.len - 1;
        if seps == 0 {
            self.prefix = Prefix::default();
        }
        let fits = self.place(sep) == Ordering::Equal;
        let at = self.sep_start(i);
        let old = self.seps.len();
        self.seps.resize(old + sep.len(), 0);
        self.seps.copy_within(at..old, at + sep.len());
        self.seps[at..at + sep.len()].copy_from_slice(sep);
        self.ends.copy_within(i..seps, i + 1);
        self.heads.copy_within(i..seps, i + 1);
        let add = offset(sep.len());
        for end in &mut self.ends[i + 1..=seps] {
            *end += add;
        }
        self.ends[i] = offset(at + sep.len());
        self.kids[i + 1..=self.len].rotate_right(1);
        self.kids[i + 1] = Some(kid);
        self.len += 1;
        if fits {
            self.heads[i] = self.prefix.head(sep);
        } else {
            self.reprefix();
        }
    }

    /// Takes child `i` out, with the separator before it, or after it for
    /// the first. Returns both; the separator is empty if there was none.
    fn take(&mut self, i: usize) -> (Arc<Node>, SmallBytes) {
        let n = self.len;
        let seps = n - 1;
        let sep = if seps > 0 {
            let s = i.saturating_sub(1);
            let (from, to) = (self.sep_start(s), self.ends[s] as usize);
            let bytes = SmallBytes::copy_from_slice(&self.seps[from..to]);
            self.seps.drain(from..to);
            let gone = offset(to - from);
            self.ends.copy_within(s + 1..seps, s);
            self.heads.copy_within(s + 1..seps, s);
            for end in &mut self.ends[s..seps - 1] {
                *end -= gone;
            }
            bytes
        } else {
            SmallBytes::new()
        };
        let kid = self.kids[i].take().expect("a child");
        self.kids[i..n].rotate_left(1);
        self.len = n - 1;
        if self.len <= 1 {
            self.prefix = Prefix::default();
        }
        (kid, sep)
    }

    /// Splits the node in two: it keeps the first half of its children, and
    /// returns the separator between the halves and the rest.
    fn split(&mut self) -> (SmallBytes, Inner) {
        let n = self.len;
        let half = n / 2;
        let up = SmallBytes::copy_from_slice(self.key(half - 1));
        let mut right = Inner {
            birth: self.birth,
            len: n - half,
            prefix: Prefix::default(),
            heads: [0; MAX],
            ends: [0; MAX],
            kids: [const { None }; MAX + 1],
            seps: Vec::with_capacity(self.seps.len() - self.sep_start(half) + ROOM),
        };
        for (j, s) in (half..n - 1).enumerate() {
            right.seps.extend_from_slice(self.key(s));
            right.ends[j] = offset(right.seps.len());
        }
        for (slot, kid) in right.kids.iter_mut().zip(&mut self.kids[half..n]) {
            *slot = kid.take();
        }
        self.seps.truncate(self.sep_start(half - 1));
        self.len = half;
        self.reprefix();
        right.reprefix();
        (up, right)
    }

    /// Takes every child of `right`, whose keys all follow its own, with
    /// `sep` between.
    fn append(&mut self, sep: &[u8], right: &mut Inner) {
        let mut s = self.len - 1;
        self.seps.extend_from_slice(sep);
        self.ends[s] = offset(self.seps.len());
        for r in 0..right.len.saturating_sub(1) {
            s += 1;
            self.seps.extend_from_slice(right.key(r));
            self.ends[s] = offset(self.seps.len());
        }
        let moved = right.len;
        for (slot, kid) in self.kids[self.len..]
            .iter_mut()
            .zip(&mut right.kids[..moved])
        {
            *slot = kid.take();
        }
        self.len += right.len;
        right.len = 0;
        self.reprefix();
    }
}

#[derive(Clone)]
enum Node {
    Leaf(Leaf),
    Inner(Inner),
}

impl Node {
    fn size(&self) -> usize {
        match self {
            Node::Leaf(leaf) => leaf.len,
            Node::Inner(inner) => inner.len,
        }
    }

    /// The stamp of the version it was written for.
    fn birth(&self) -> u64 {
        match self {
            Node::Leaf(leaf) => leaf.birth,
            Node::Inner(inner) => inner.birth,
        }
    }

    fn stamp(&mut self, birth: u64) {
        match self {
            Node::Leaf(leaf) => leaf.birth = birth,
            Node::Inner(inner) => inner.birth = birth,
        }
    }

    /// The bytes of the node itself, about: its allocation and the buffer of
    /// its bytes, as long as they are, and for a leaf its list of long
    /// values. A copy has the size of what it copied.
    fn own(&self) -> u64 {
        let buffers = match self {
            Node::Leaf(leaf) => {
                leaf.bytes.len() + leaf.long.len() * std::mem::size_of::<Arc<[u8]>>()
            }
            Node::Inner(inner) => inner.seps.len(),
        };
        (COUNTS + std::mem::size_of::<Node>() + buffers) as u64
    }

    /// Counts the node and everything below it, each by its own stamp: the
    /// newest tree lets them go while a version holds the node.
    fn charge_all(&self, ledger: &mut Ledger) {
        ledger.charge(self.birth(), self.own());
        match self {
            Node::Leaf(leaf) => {
                for (value, birth) in leaf.longs() {
                    ledger.charge(birth, long_size(value));
                }
            }
            Node::Inner(inner) => {
                for kid in inner.kids[..inner.len].iter().flatten() {
                    kid.charge_all(ledger);
                }
            }
        }
    }
}

/// Counts what the newest tree, letting `node` go, leaves to the versions
/// alone: all of it if a version shares the node, else what below it a
/// version shares.
fn let_go(node: &Arc<Node>, ledger: &mut Ledger) {
    if Arc::strong_count(node) > 1 {
        return node.charge_all(ledger);
    }
    match &**node {
        Node::Leaf(leaf) => {
            for (value, birth) in leaf.longs() {
                let_go_long(value, birth, ledger);
            }
        }
        Node::Inner(inner) => {
            for kid in inner.kids[..inner.len].iter().flatten() {
                let_go(kid, ledger);
            }
        }
    }
}

/// A table's tree. Cloning it is a snapshot.
#[derive(Clone, Default)]
pub(crate) struct Tree {
    root: Option<Arc<Node>>,
    len: usize,
    bytes: usize,
}

/// What a visit of a range found when it stopped.
enum Flow {
    /// Go on: the range may hold more to the visited side.
    On,
    /// The range's far bound was passed: it was read to its end.
    End,
    /// The limit was reached with more of the range left.
    More,
}

impl Tree {
    /// How many entries it holds.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// The bytes of its keys and values.
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Lets the tree go, as the newest: counts what the versions still
    /// hold of it.
    pub(crate) fn let_go(self, ledger: &mut Ledger) {
        if let Some(root) = &self.root {
            let_go(root, ledger);
        }
    }

    pub(crate) fn get(&self, key: &[u8]) -> Option<&[u8]> {
        let mut node = self.root.as_deref()?;
        loop {
            match node {
                Node::Leaf(leaf) => return leaf.find(key).ok().map(|i| leaf.val(i)),
                Node::Inner(inner) => node = inner.kid(inner.child(key)).as_ref(),
            }
        }
    }

    /// Puts `value` under `key`.
    pub(crate) fn put(&mut self, key: &[u8], value: &[u8], ledger: &mut Ledger) {
        let added = key.len() + value.len();
        let Some(root) = self.root.as_mut() else {
            let mut leaf = Leaf::with_room(added + ROOM, ledger.now());
            leaf.push(key, Value::New(value, ledger.now()));
            self.root = Some(Arc::new(Node::Leaf(leaf)));
            self.len = 1;
            self.bytes = added;
            return;
        };
        let (old, split) = insert(root, key, value, ledger);
        match old {
            Some(old) => self.bytes = self.bytes + added - key.len() - old,
            None => {
                self.len += 1;
                self.bytes += added;
            }
        }
        if let Some((sep, right)) = split {
            let left = self.root.take().expect("a root that split");
            let pair = Inner::pair(left, &sep, right, ledger.now());
            self.root = Some(Arc::new(Node::Inner(pair)));
        }
    }

    /// Deletes `key`. Returns whether it was there.
    pub(crate) fn delete(&mut self, key: &[u8], ledger: &mut Ledger) -> bool {
        let Some(old) = self.get(key).map(<[u8]>::len) else {
            return false;
        };
        let root = self.root.as_mut().expect("a key found has a root");
        remove(root, key, ledger);
        self.len -= 1;
        self.bytes -= key.len() + old;
        self.settle(ledger);
        true
    }

    /// Deletes every key from `from`, included, to `to`, not included.
    /// Returns how many it deleted.
    pub(crate) fn delete_range(&mut self, from: &[u8], to: &[u8], ledger: &mut Ledger) -> usize {
        if from >= to {
            return 0;
        }
        let mut any = false;
        self.range(KeyRange::between(from, to), 1, &mut |_, _| any = true);
        if !any {
            return 0;
        }
        let root = self.root.as_mut().expect("a key found has a root");
        let (count, bytes) = remove_range(root, from, to, ledger);
        self.len -= count;
        self.bytes -= bytes;
        self.settle(ledger);
        count
    }

    /// Takes a root left with one child or none down.
    fn settle(&mut self, ledger: &mut Ledger) {
        loop {
            let next = match self.root.as_deref() {
                Some(Node::Inner(inner)) if inner.len == 1 => Some(Arc::clone(inner.kid(0))),
                Some(node) if node.size() == 0 => None,
                _ => return,
            };
            let old = std::mem::replace(&mut self.root, next).expect("a root to take down");
            // Its child stays in the tree; a version that shares the root
            // keeps the node alone.
            if Arc::strong_count(&old) > 1 {
                ledger.charge(old.birth(), old.own());
            }
        }
    }

    /// Visits the entries of `range` in its order, at most `limit` of them.
    /// Returns true when the range was read to its end.
    pub(crate) fn range(
        &self,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> bool {
        let Some(root) = self.root.as_deref() else {
            return true;
        };
        let mut left = limit;
        let flow = if range.is_reverse() {
            backward(root, &range, &mut left, visit)
        } else {
            forward(root, &range, &mut left, visit)
        };
        !matches!(flow, Flow::More)
    }

    /// Returns a zero-allocation stack-backed forward cursor positioned at the
    /// first entry whose key is `>= lower`.
    pub(crate) fn seek_forward(&self, lower: &[u8]) -> TreeFwdCursor<'_> {
        let mut cursor = TreeFwdCursor::empty();
        let Some(mut node) = self.root.as_deref() else {
            return cursor;
        };
        loop {
            debug_assert!(cursor.depth < MAX_TREE_DEPTH);
            match node {
                Node::Inner(inner) => {
                    let i = inner.child(lower);
                    cursor.frames[cursor.depth] = Some(FwdFrame::Inner { inner, next: i + 1 });
                    cursor.depth += 1;
                    node = inner.kid(i).as_ref();
                }
                Node::Leaf(leaf) => {
                    let first = leaf.rank(lower, false);
                    cursor.frames[cursor.depth] = Some(FwdFrame::Leaf { leaf, next: first });
                    cursor.depth += 1;
                    return cursor;
                }
            }
        }
    }

    /// Returns a lazy streaming iterator over `(key, value)` pairs within
    /// `(start, end)` in ascending (`!reverse`) or descending (`reverse`) order.
    pub(crate) fn iter_range(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
        reverse: bool,
    ) -> TreeIter<'_> {
        let start_owned = start.map(<[u8]>::to_vec);
        let end_owned = end.map(<[u8]>::to_vec);
        let mut stack = Vec::new();
        if let Some(root) = self.root.as_deref() {
            stack = Vec::with_capacity(8);
            push_iter_node(&mut stack, root, &start_owned, &end_owned, reverse);
        }
        TreeIter {
            stack,
            start: start_owned,
            end: end_owned,
            reverse,
            done: false,
        }
    }
}

const MAX_TREE_DEPTH: usize = 24;

#[derive(Clone, Copy)]
enum FwdFrame<'a> {
    Inner { inner: &'a Inner, next: usize },
    Leaf { leaf: &'a Leaf, next: usize },
}

/// Zero-allocation stack-backed forward cursor over a [`Tree`].
pub(crate) struct TreeFwdCursor<'a> {
    frames: [Option<FwdFrame<'a>>; MAX_TREE_DEPTH],
    depth: usize,
}

impl<'a> TreeFwdCursor<'a> {
    fn empty() -> Self {
        Self {
            frames: [None; MAX_TREE_DEPTH],
            depth: 0,
        }
    }

    /// Advances the cursor and returns the next `(key, value)` pair strictly
    /// below `upper` (when `Some`), or `None` once exhausted or reaching `upper`.
    pub(crate) fn next_below(&mut self, upper: Option<&[u8]>) -> Option<(&'a [u8], &'a [u8])> {
        while self.depth > 0 {
            let top = self.frames[self.depth - 1]
                .as_mut()
                .expect("depth > 0 has active frame");
            match top {
                FwdFrame::Leaf { leaf, next } => {
                    if *next >= leaf.len() {
                        self.depth -= 1;
                        self.frames[self.depth] = None;
                        continue;
                    }
                    let i = *next;
                    *next += 1;
                    let k = leaf.key(i);
                    if upper.is_some_and(|hi| k >= hi) {
                        self.depth = 0;
                        return None;
                    }
                    return Some((k, leaf.val(i)));
                }
                FwdFrame::Inner { inner, next } => {
                    if *next >= inner.len {
                        self.depth -= 1;
                        self.frames[self.depth] = None;
                        continue;
                    }
                    let i = *next;
                    *next += 1;
                    if let Some(kid) = inner.kids[i].as_deref() {
                        let frame = match kid {
                            Node::Inner(child_inner) => FwdFrame::Inner {
                                inner: child_inner,
                                next: 0,
                            },
                            Node::Leaf(child_leaf) => FwdFrame::Leaf {
                                leaf: child_leaf,
                                next: 0,
                            },
                        };
                        debug_assert!(self.depth < MAX_TREE_DEPTH);
                        self.frames[self.depth] = Some(frame);
                        self.depth += 1;
                    }
                }
            }
        }
        None
    }
}

enum IterFrame<'a> {
    InnerFwd { inner: &'a Inner, next: usize },
    InnerRev { inner: &'a Inner, rem: usize },
    LeafFwd { leaf: &'a Leaf, next: usize },
    LeafRev { leaf: &'a Leaf, rem: usize },
}

fn bound_as_slice(bound: &Bound<Vec<u8>>) -> Bound<&[u8]> {
    match bound {
        Bound::Included(v) => Bound::Included(v.as_slice()),
        Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
        Bound::Unbounded => Bound::Unbounded,
    }
}

fn push_iter_node<'a>(
    stack: &mut Vec<IterFrame<'a>>,
    node: &'a Node,
    start: &Bound<Vec<u8>>,
    end: &Bound<Vec<u8>>,
    reverse: bool,
) {
    match (node, reverse) {
        (Node::Inner(inner), false) => {
            let first = match start {
                Bound::Included(s) | Bound::Excluded(s) => inner.child(s),
                Bound::Unbounded => 0,
            };
            stack.push(IterFrame::InnerFwd { inner, next: first });
        }
        (Node::Inner(inner), true) => {
            let last = match end {
                Bound::Included(e) => inner.rank(e, true),
                Bound::Excluded(e) => inner.rank(e, false),
                Bound::Unbounded => inner.len - 1,
            };
            stack.push(IterFrame::InnerRev {
                inner,
                rem: last + 1,
            });
        }
        (Node::Leaf(leaf), false) => {
            let first = match start {
                Bound::Included(s) => leaf.rank(s, false),
                Bound::Excluded(s) => leaf.rank(s, true),
                Bound::Unbounded => 0,
            };
            stack.push(IterFrame::LeafFwd { leaf, next: first });
        }
        (Node::Leaf(leaf), true) => {
            let stop = match end {
                Bound::Included(e) => leaf.rank(e, true),
                Bound::Excluded(e) => leaf.rank(e, false),
                Bound::Unbounded => leaf.len(),
            };
            stack.push(IterFrame::LeafRev { leaf, rem: stop });
        }
    }
}

/// Lazy forward or reverse range iterator over [`Tree`].
pub(crate) struct TreeIter<'a> {
    stack: Vec<IterFrame<'a>>,
    start: Bound<Vec<u8>>,
    end: Bound<Vec<u8>>,
    reverse: bool,
    done: bool,
}

impl<'a> Iterator for TreeIter<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        while let Some(top) = self.stack.last_mut() {
            match top {
                IterFrame::LeafFwd { leaf, next } => {
                    if *next >= leaf.len() {
                        self.stack.pop();
                        continue;
                    }
                    let i = *next;
                    *next += 1;
                    let k = leaf.key(i);
                    if !below_end(k, bound_as_slice(&self.end)) {
                        self.done = true;
                        self.stack.clear();
                        return None;
                    }
                    return Some((k, leaf.val(i)));
                }
                IterFrame::LeafRev { leaf, rem } => {
                    if *rem == 0 {
                        self.stack.pop();
                        continue;
                    }
                    *rem -= 1;
                    let i = *rem;
                    let k = leaf.key(i);
                    if !above_start(k, bound_as_slice(&self.start)) {
                        self.done = true;
                        self.stack.clear();
                        return None;
                    }
                    return Some((k, leaf.val(i)));
                }
                IterFrame::InnerFwd { inner, next } => {
                    if *next >= inner.len {
                        self.stack.pop();
                        continue;
                    }
                    let i = *next;
                    *next += 1;
                    if let Some(kid) = inner.kids[i].as_deref() {
                        push_iter_node(&mut self.stack, kid, &self.start, &self.end, self.reverse);
                    }
                }
                IterFrame::InnerRev { inner, rem } => {
                    if *rem == 0 {
                        self.stack.pop();
                        continue;
                    }
                    *rem -= 1;
                    let i = *rem;
                    if let Some(kid) = inner.kids[i].as_deref() {
                        push_iter_node(&mut self.stack, kid, &self.start, &self.end, self.reverse);
                    }
                }
            }
        }
        self.done = true;
        None
    }
}

fn above_start(key: &[u8], start: Bound<&[u8]>) -> bool {
    match start {
        Bound::Included(s) => key >= s,
        Bound::Excluded(s) => key > s,
        Bound::Unbounded => true,
    }
}

fn below_end(key: &[u8], end: Bound<&[u8]>) -> bool {
    match end {
        Bound::Included(e) => key <= e,
        Bound::Excluded(e) => key < e,
        Bound::Unbounded => true,
    }
}

fn forward(
    node: &Node,
    range: &KeyRange<'_>,
    left: &mut usize,
    visit: &mut dyn FnMut(&[u8], &[u8]),
) -> Flow {
    match node {
        Node::Leaf(leaf) => {
            let first = match range.start() {
                Bound::Included(s) => leaf.rank(s, false),
                Bound::Excluded(s) => leaf.rank(s, true),
                Bound::Unbounded => 0,
            };
            for i in first..leaf.len() {
                let k = leaf.key(i);
                if !below_end(k, range.end()) {
                    return Flow::End;
                }
                if *left == 0 {
                    return Flow::More;
                }
                *left -= 1;
                visit(k, leaf.val(i));
            }
            Flow::On
        }
        Node::Inner(inner) => {
            let first = match range.start() {
                Bound::Included(s) | Bound::Excluded(s) => inner.child(s),
                Bound::Unbounded => 0,
            };
            for kid in inner.kids[first..inner.len].iter().flatten() {
                match forward(kid, range, left, visit) {
                    Flow::On => {}
                    stop => return stop,
                }
            }
            Flow::On
        }
    }
}

fn backward(
    node: &Node,
    range: &KeyRange<'_>,
    left: &mut usize,
    visit: &mut dyn FnMut(&[u8], &[u8]),
) -> Flow {
    match node {
        Node::Leaf(leaf) => {
            let end = match range.end() {
                Bound::Included(e) => leaf.rank(e, true),
                Bound::Excluded(e) => leaf.rank(e, false),
                Bound::Unbounded => leaf.len(),
            };
            for i in (0..end).rev() {
                let k = leaf.key(i);
                if !above_start(k, range.start()) {
                    return Flow::End;
                }
                if *left == 0 {
                    return Flow::More;
                }
                *left -= 1;
                visit(k, leaf.val(i));
            }
            Flow::On
        }
        Node::Inner(inner) => {
            let last = match range.end() {
                Bound::Included(e) => inner.rank(e, true),
                Bound::Excluded(e) => inner.rank(e, false),
                Bound::Unbounded => inner.len - 1,
            };
            for kid in inner.kids[..=last].iter().rev().flatten() {
                match backward(kid, range, left, visit) {
                    Flow::On => {}
                    stop => return stop,
                }
            }
            Flow::On
        }
    }
}

type Split = Option<(SmallBytes, Arc<Node>)>;

/// `node`, to be written for the version being made, and stamped so: copied
/// first if a version shares it, and the node counted, since the versions
/// alone keep it as it was.
fn write<'a>(node: &'a mut Arc<Node>, ledger: &mut Ledger) -> &'a mut Node {
    // No node has a weak reference, so `make_mut` copies exactly when
    // another holds it; a plain load of the count, which the timings of
    // the tests can bear, where `get_mut` would take the count's line.
    #[cfg(test)]
    if Arc::strong_count(node) > 1 {
        tally::copied(node);
    }
    // Whether it copied is told by where the node now is, which costs no
    // load of the count beside the one `make_mut` makes.
    let before = Arc::as_ptr(node);
    let node = Arc::make_mut(node);
    if !std::ptr::eq(before, node) {
        // The copy has the stamp and the size of what it copied.
        ledger.charge(node.birth(), node.own());
    }
    node.stamp(ledger.now());
    node
}

/// What searches read and writes copied, counted on this thread, for the
/// tests that bound what a read and a write cost.
#[cfg(test)]
pub(crate) mod tally {
    use std::cell::Cell;

    use super::Node;

    /// What searches read and writes copied since the tally was last taken.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct Tally {
        /// Leaves copied.
        pub leaves: u64,
        /// Inner nodes copied.
        pub inners: u64,
        /// Reference counts the copies raised: one for each child of an
        /// inner node and each long value of a leaf. Each is lowered again
        /// when the version holding the original goes.
        pub counts: u64,
        /// Bytes of keys and values the leaves copied held.
        pub bytes: u64,
        /// Children whose counts were read, all together, before an inner
        /// node's copy raised them or its drop lowered them.
        pub touched: u64,
        /// Keys whose own bytes a search read, outside the heads.
        pub probes: u64,
    }

    thread_local! {
        static TALLY: Cell<Tally> = const {
            Cell::new(Tally {
                leaves: 0,
                inners: 0,
                counts: 0,
                bytes: 0,
                touched: 0,
                probes: 0,
            })
        };
    }

    /// The tally since it was last taken, which starts again from zero.
    pub(crate) fn take() -> Tally {
        TALLY.replace(Tally::default())
    }

    fn add(f: impl FnOnce(&mut Tally)) {
        let mut t = TALLY.get();
        f(&mut t);
        TALLY.set(t);
    }

    pub(super) fn copied(node: &Node) {
        add(|t| match node {
            Node::Leaf(leaf) => {
                t.leaves += 1;
                t.counts += leaf.long.len() as u64;
                t.bytes += leaf.bytes.len() as u64;
            }
            Node::Inner(inner) => {
                t.inners += 1;
                t.counts += inner.len as u64;
            }
        });
    }

    pub(super) fn touched(kids: usize) {
        add(|t| t.touched += kids as u64);
    }

    pub(super) fn probe() {
        add(|t| t.probes += 1);
    }
}

/// Puts `value` under `key` below `node`. Returns the length of the value it
/// replaced, and the right half if the node split.
fn insert(
    node: &mut Arc<Node>,
    key: &[u8],
    value: &[u8],
    ledger: &mut Ledger,
) -> (Option<usize>, Split) {
    match write(node, ledger) {
        Node::Leaf(leaf) => match leaf.find(key) {
            Ok(i) => (Some(leaf.set(i, value, ledger)), None),
            Err(i) => {
                leaf.insert(i, key, Value::New(value, ledger.now()));
                if leaf.len() <= MAX {
                    return (None, None);
                }
                let right = leaf.split_off(leaf.len() / 2);
                let sep = SmallBytes::copy_from_slice(right.key(0));
                (None, Some((sep, Arc::new(Node::Leaf(right)))))
            }
        },
        Node::Inner(inner) => {
            let i = inner.child(key);
            let (old, split) = insert(inner.kid_mut(i), key, value, ledger);
            let Some((sep, right)) = split else {
                return (old, None);
            };
            inner.insert(i, &sep, right);
            if inner.len <= MAX {
                return (old, None);
            }
            let (sep, right) = inner.split();
            (old, Some((sep, Arc::new(Node::Inner(right)))))
        }
    }
}

/// Removes `key`, which is there, below `node`.
fn remove(node: &mut Arc<Node>, key: &[u8], ledger: &mut Ledger) {
    match write(node, ledger) {
        Node::Leaf(leaf) => {
            if let Ok(i) = leaf.find(key) {
                leaf.remove(i, ledger);
            }
        }
        Node::Inner(inner) => {
            let i = inner.child(key);
            remove(inner.kid_mut(i), key, ledger);
            repair(inner, ledger);
        }
    }
}

/// Removes the keys from `from` to `to` below `node`. Returns how many, and
/// their bytes.
fn remove_range(
    node: &mut Arc<Node>,
    from: &[u8],
    to: &[u8],
    ledger: &mut Ledger,
) -> (usize, usize) {
    match write(node, ledger) {
        Node::Leaf(leaf) => {
            let lo = leaf.rank(from, false);
            let hi = leaf.rank(to, false);
            let bytes = leaf.weight(lo..hi);
            leaf.drain(lo, hi, ledger);
            (hi - lo, bytes)
        }
        Node::Inner(inner) => {
            let lo = inner.child(from);
            // The last child that may hold a key below `to`.
            let hi = inner.rank(to, false);
            let (mut count, mut bytes) = (0, 0);
            // Children wholly inside the range go at once.
            if hi > lo + 1 {
                for kid in inner.kids[lo + 1..hi].iter().flatten() {
                    let (c, b) = measure(kid);
                    count += c;
                    bytes += b;
                }
                for _ in lo + 1..hi {
                    let (kid, _) = inner.take(lo + 1);
                    let_go(&kid, ledger);
                }
            }
            let (c, b) = remove_range(inner.kid_mut(lo), from, to, ledger);
            count += c;
            bytes += b;
            if hi > lo {
                let (c, b) = remove_range(inner.kid_mut(lo + 1), from, to, ledger);
                count += c;
                bytes += b;
            }
            repair(inner, ledger);
            (count, bytes)
        }
    }
}

/// How many entries are below `node`, and their bytes.
fn measure(node: &Node) -> (usize, usize) {
    match node {
        Node::Leaf(leaf) => (leaf.len(), leaf.weight(0..leaf.len())),
        Node::Inner(inner) => {
            inner.kids[..inner.len]
                .iter()
                .flatten()
                .fold((0, 0), |(c, b), kid| {
                    let (kc, kb) = measure(kid);
                    (c + kc, b + kb)
                })
        }
    }
}

/// Removes empty children and merges small ones with a neighbour they fit
/// beside.
fn repair(inner: &mut Inner, ledger: &mut Ledger) {
    let mut i = 0;
    while i < inner.len {
        let size = inner.kid(i).size();
        if size == 0 {
            let (kid, _) = inner.take(i);
            let_go(&kid, ledger);
            continue;
        }
        if i + 1 < inner.len {
            let next = inner.kid(i + 1).size();
            if (size < MIN || next < MIN) && size + next <= MAX && next > 0 {
                let (right, sep) = inner.take(i + 1);
                merge(inner.kid_mut(i), right, &sep, ledger);
                continue;
            }
        }
        i += 1;
    }
}

/// Moves what `right` holds into `left`. What was below `right` stays in
/// the tree; a version that shares `right` keeps the node alone.
fn merge(left: &mut Arc<Node>, right: Arc<Node>, sep: &[u8], ledger: &mut Ledger) {
    if Arc::strong_count(&right) > 1 {
        ledger.charge(right.birth(), right.own());
    }
    match (write(left, ledger), &*right) {
        (Node::Leaf(left), Node::Leaf(right)) => left.extend(right),
        (Node::Inner(left), Node::Inner(_)) => {
            let mut right = Arc::unwrap_or_clone(right);
            let Node::Inner(right) = &mut right else {
                unreachable!("matched as inner");
            };
            left.append(sep, right);
        }
        _ => unreachable!("siblings are at one depth"),
    }
}

/// Every allocation of a tree, by its address: each node and each long
/// value, with its bytes as the ledger counts them.
#[cfg(test)]
pub(crate) fn allocations(tree: &Tree) -> std::collections::HashMap<usize, u64> {
    fn walk(node: &Arc<Node>, into: &mut std::collections::HashMap<usize, u64>) {
        into.insert(Arc::as_ptr(node) as usize, node.own());
        match &**node {
            Node::Leaf(leaf) => {
                for value in &leaf.long {
                    into.insert(Arc::as_ptr(value) as *const u8 as usize, long_size(value));
                }
            }
            Node::Inner(inner) => {
                for kid in inner.kids[..inner.len].iter().flatten() {
                    walk(kid, into);
                }
            }
        }
    }
    let mut all = std::collections::HashMap::new();
    if let Some(root) = &tree.root {
        walk(root, &mut all);
    }
    all
}

#[cfg(test)]
mod parts;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use zr_base::Rng;

    use super::*;

    /// The map a test keeps beside a tree.
    type Map = BTreeMap<Vec<u8>, Vec<u8>>;

    /// Checks that every key of a node has the node's prefix and is a
    /// comparison it places as `Equal`, and that its head is the number of
    /// its eight bytes after the prefix.
    fn heads(node: &Node) {
        fn each(sorted: &impl Sorted) {
            let prefix = sorted.prefix();
            let len = prefix.len as usize;
            let held = len.min(PREFIX);
            for (i, &head) in sorted.heads().iter().enumerate() {
                let k = sorted.key(i);
                assert!(k.len() >= len, "a key shorter than its node's prefix");
                assert_eq!(&k[..held], &prefix.bytes[..held]);
                assert_eq!(&k[..len], &sorted.key(0)[..len]);
                assert_eq!(sorted.place(k), Ordering::Equal);
                let mut eight = [0u8; 8];
                let rest = &k[len..];
                eight[..rest.len().min(8)].copy_from_slice(&rest[..rest.len().min(8)]);
                assert_eq!(head, u64::from_be_bytes(eight));
            }
        }
        match node {
            Node::Leaf(leaf) => each(leaf),
            Node::Inner(inner) => each(inner),
        }
    }

    /// Checks the tree's shape: separators order the children, leaves are
    /// at one depth, no node is empty but an empty root, and no node or
    /// long value is stamped after the node above it.
    fn check(tree: &Tree) {
        fn walk(
            node: &Node,
            lo: Option<&[u8]>,
            hi: Option<&[u8]>,
            depth: usize,
            leaves: &mut Vec<usize>,
        ) {
            assert!(node.size() > 0, "an empty node below the root");
            assert!(node.size() <= MAX);
            heads(node);
            match node {
                Node::Leaf(leaf) => {
                    let mut at = 0;
                    let mut longs = Vec::new();
                    for i in 0..leaf.len() {
                        let [key_end, end] = leaf.ends[i];
                        assert!(at <= key_end as usize && key_end <= end & !LONG);
                        at = (end & !LONG) as usize;
                        match leaf.held(i) {
                            (held, true) => {
                                assert_eq!(held.len(), LONG_HELD);
                                assert!(born(held) <= leaf.birth, "a value after its leaf");
                                longs.push(index(held));
                                assert!(leaf.long[index(held)].len() > SHORT);
                            }
                            (held, false) => assert!(held.len() <= SHORT),
                        }
                        let k = leaf.key(i);
                        assert!(i == 0 || leaf.key(i - 1) < k);
                        assert!(lo.is_none_or(|lo| k >= lo));
                        assert!(hi.is_none_or(|hi| k < hi));
                    }
                    assert_eq!(at, leaf.bytes.len());
                    assert!(leaf.len() <= MAX);
                    longs.sort_unstable();
                    let each: Vec<usize> = (0..leaf.long.len()).collect();
                    assert_eq!(longs, each, "each long value held by one entry");
                    leaves.push(depth);
                }
                Node::Inner(inner) => {
                    let n = inner.len;
                    assert!(inner.kids[..n].iter().all(Option::is_some));
                    assert!(inner.kids[n..].iter().all(Option::is_none));
                    assert_eq!(
                        inner.ends[..n - 1].last().map_or(0, |&e| e as usize),
                        inner.seps.len()
                    );
                    for i in 1..n.saturating_sub(1) {
                        assert!(inner.key(i - 1) < inner.key(i), "separators in order");
                    }
                    for i in 0..n {
                        let klo = if i == 0 { lo } else { Some(inner.key(i - 1)) };
                        let khi = if i == n - 1 { hi } else { Some(inner.key(i)) };
                        assert!(
                            inner.kid(i).birth() <= inner.birth,
                            "a node after its parent"
                        );
                        walk(inner.kid(i), klo, khi, depth + 1, leaves);
                    }
                }
            }
        }
        let mut leaves = Vec::new();
        if let Some(root) = tree.root.as_deref() {
            walk(root, None, None, 0, &mut leaves);
        }
        assert!(
            leaves.windows(2).all(|w| w[0] == w[1]),
            "leaves at one depth"
        );
    }

    fn all(tree: &Tree) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        assert!(tree.range(KeyRange::all(), usize::MAX, &mut |k, v| {
            out.push((k.to_vec(), v.to_vec()))
        }));
        out
    }

    fn key(rng: &mut Rng, space: u64) -> Vec<u8> {
        let n = rng.below(space);
        // Keys of several lengths, some long enough to leave the node.
        let mut k = format!("{n:06}").into_bytes();
        if n.is_multiple_of(7) {
            k.extend_from_slice(&[b'x'; 40]);
        }
        k
    }

    /// Keys of a prefix longer than a node holds and a number: some cut
    /// short, inside the prefix or the number, so that keys are prefixes of
    /// others; some with zeros after, which their heads do not tell apart;
    /// some that differ only past the eight bytes their heads hold.
    fn long_key(rng: &mut Rng, space: u64) -> Vec<u8> {
        let n = rng.below(space);
        let mut k = vec![b'p'; 30];
        k.extend_from_slice(format!("{n:06}").as_bytes());
        match rng.below(6) {
            0 => k.truncate(rng.below(37) as usize),
            1 => k.extend_from_slice(&[0; 3]),
            2 => k.extend_from_slice(&[b'q'; 12]),
            3 => {
                k.extend_from_slice(&[b'q'; 12]);
                k.push(b'r');
            }
            _ => {}
        }
        k
    }

    fn bound(rng: &mut Rng, k: Vec<u8>) -> Bound<Vec<u8>> {
        match rng.below(3) {
            0 => Bound::Included(k),
            1 => Bound::Excluded(k),
            _ => Bound::Unbounded,
        }
    }

    fn as_ref(b: &Bound<Vec<u8>>) -> Bound<&[u8]> {
        match b {
            Bound::Included(k) => Bound::Included(k),
            Bound::Excluded(k) => Bound::Excluded(k),
            Bound::Unbounded => Bound::Unbounded,
        }
    }

    /// The tree beside a map: every operation, every range read, every
    /// snapshot left untouched by later writes.
    #[test]
    fn the_tree_matches_a_map() {
        against_a_map(key);
    }

    /// The same, with keys that share a prefix longer than a node holds.
    #[test]
    fn the_tree_matches_a_map_with_long_shared_prefixes() {
        against_a_map(long_key);
    }

    /// The tree beside a map, with keys from `key`.
    fn against_a_map(key: fn(&mut Rng, u64) -> Vec<u8>) {
        for seed in 0..40 {
            let mut rng = Rng::new(seed);
            let space = [20, 300, 3000][seed as usize % 3];
            let mut tree = Tree::default();
            let mut ledger = Ledger::default();
            let mut map = BTreeMap::<Vec<u8>, Vec<u8>>::new();
            let mut snaps: Vec<(Tree, Map)> = Vec::new();
            for step in 0..3000 {
                match rng.below(20) {
                    0..=10 => {
                        let k = key(&mut rng, space);
                        // Values short and long, about one in four longer
                        // than a leaf holds in its own bytes.
                        let len = if rng.chance(1, 4) {
                            SHORT as u64 + 1 + rng.below(150)
                        } else {
                            rng.below(SHORT as u64 + 1)
                        };
                        let mut v = vec![0u8; len as usize];
                        rng.fill(&mut v);
                        tree.put(&k, &v, &mut ledger);
                        map.insert(k, v);
                    }
                    11..=14 => {
                        let k = key(&mut rng, space);
                        assert_eq!(tree.delete(&k, &mut ledger), map.remove(&k).is_some());
                    }
                    15 => {
                        let a = key(&mut rng, space);
                        let b = key(&mut rng, space);
                        let (a, b) = if a <= b { (a, b) } else { (b, a) };
                        let gone: Vec<_> = map
                            .range(a.clone()..b.clone())
                            .map(|(k, _)| k.clone())
                            .collect();
                        for k in &gone {
                            map.remove(k);
                        }
                        assert_eq!(tree.delete_range(&a, &b, &mut ledger), gone.len());
                    }
                    16..=18 => {
                        let lo = key(&mut rng, space);
                        let lo = bound(&mut rng, lo);
                        let hi = key(&mut rng, space);
                        let hi = bound(&mut rng, hi);
                        let limit = rng.below(50) as usize;
                        let reverse = rng.chance(1, 2);
                        let mut range = KeyRange::new(as_ref(&lo), as_ref(&hi));
                        if reverse {
                            range = range.rev();
                        }
                        let valid = match (&lo, &hi) {
                            (
                                Bound::Included(a) | Bound::Excluded(a),
                                Bound::Included(b) | Bound::Excluded(b),
                            ) => a < b,
                            _ => true,
                        };
                        if !valid {
                            continue;
                        }
                        let want: Vec<_> = map
                            .range::<[u8], _>((as_ref(&lo), as_ref(&hi)))
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect();
                        let want_ordered: Vec<_> = if reverse {
                            want.iter().rev().cloned().collect()
                        } else {
                            want.clone()
                        };
                        let mut got = Vec::new();
                        let ended = tree
                            .range(range, limit, &mut |k, v| got.push((k.to_vec(), v.to_vec())));
                        let take = want_ordered.len().min(limit);
                        assert_eq!(got, want_ordered[..take], "seed {seed} step {step}");
                        assert_eq!(
                            ended,
                            want_ordered.len() <= limit,
                            "seed {seed} step {step}"
                        );
                    }
                    _ => {
                        snaps.push((tree.clone(), map.clone()));
                        if snaps.len() > 4 {
                            snaps.remove(0);
                        }
                        // What is written after a snapshot is stamped later.
                        ledger.advance();
                    }
                }
                assert_eq!(tree.len(), map.len());
                assert_eq!(
                    tree.bytes(),
                    map.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>()
                );
                if step % 97 == 0 {
                    check(&tree);
                    let k = key(&mut rng, space);
                    assert_eq!(tree.get(&k), map.get(&k).map(Vec::as_slice));
                }
            }
            check(&tree);
            assert_eq!(all(&tree), map.into_iter().collect::<Vec<_>>());
            for (snap, map) in snaps {
                check(&snap);
                assert_eq!(
                    all(&snap),
                    map.into_iter().collect::<Vec<_>>(),
                    "a snapshot changed"
                );
            }
        }
    }

    #[test]
    fn a_range_deletion_of_many_leaves_keeps_the_tree_whole() {
        let mut tree = Tree::default();
        let mut ledger = Ledger::default();
        for n in 0..20_000u32 {
            tree.put(format!("{n:08}").as_bytes(), b"v", &mut ledger);
        }
        let snap = tree.clone();
        assert_eq!(
            tree.delete_range(b"00000100", b"00019900", &mut ledger),
            19_800
        );
        check(&tree);
        assert_eq!(tree.len(), 200);
        assert_eq!(tree.delete_range(b"", b"\xff", &mut ledger), 200);
        assert_eq!(tree.len(), 0);
        assert!(tree.root.is_none());
        check(&snap);
        assert_eq!(snap.len(), 20_000);
        assert_eq!(snap.get(b"00010000"), Some(&b"v"[..]));
    }

    #[test]
    fn a_write_after_a_snapshot_copies_only_its_path() {
        let mut tree = Tree::default();
        let mut ledger = Ledger::default();
        for n in 0..10_000u32 {
            tree.put(format!("{n:08}").as_bytes(), b"v", &mut ledger);
        }
        let snap = tree.clone();
        tree.put(b"00005000", b"w", &mut ledger);
        let (Some(a), Some(b)) = (tree.root.as_deref(), snap.root.as_deref()) else {
            panic!("roots");
        };
        let (Node::Inner(a), Node::Inner(b)) = (a, b) else {
            panic!("inner roots");
        };
        assert_eq!(a.len, b.len);
        let shared = (0..a.len)
            .filter(|&i| Arc::ptr_eq(a.kid(i), b.kid(i)))
            .count();
        assert_eq!(shared, a.len - 1, "all but the written child are shared");
        assert_eq!(snap.get(b"00005000"), Some(&b"v"[..]));
        assert_eq!(tree.get(b"00005000"), Some(&b"w"[..]));
    }

    /// A leaf copied by a write after a snapshot holds its short values in
    /// its own bytes and shares its long ones: no long value is copied, and
    /// the snapshot keeps every value it had.
    #[test]
    fn a_copied_leaf_shares_its_long_values() {
        let mut tree = Tree::default();
        let mut ledger = Ledger::default();
        let mut map = Map::new();
        let long = [7u8; 200];
        for n in 0..8u32 {
            let key = format!("{n:08}").into_bytes();
            let value = if n % 2 == 0 { &long[..] } else { b"short" };
            tree.put(&key, value, &mut ledger);
            map.insert(key, value.to_vec());
        }
        let before = map.clone();
        let snap = tree.clone();
        tree.put(b"00000001", b"other", &mut ledger);
        map.insert(b"00000001".to_vec(), b"other".to_vec());
        let (Some(Node::Leaf(a)), Some(Node::Leaf(b))) =
            (tree.root.as_deref(), snap.root.as_deref())
        else {
            panic!("one leaf each");
        };
        assert!(!std::ptr::eq(a, b), "the write copied the leaf");
        assert_eq!(a.long.len(), 4);
        for (x, y) in a.long.iter().zip(&b.long) {
            assert!(Arc::ptr_eq(x, y), "a long value was copied");
        }
        // Long values set short, short ones set long, long ones replaced
        // and deleted, on the copy.
        let edits: [(&[u8], Option<&[u8]>); 5] = [
            (b"00000002", Some(b"s")),
            (b"00000003", Some(&[9; 100])),
            (b"00000004", Some(&[8; 300])),
            (b"00000000", None),
            (b"00000006", None),
        ];
        for (key, value) in edits {
            match value {
                Some(value) => {
                    tree.put(key, value, &mut ledger);
                    map.insert(key.to_vec(), value.to_vec());
                }
                None => {
                    assert!(tree.delete(key, &mut ledger));
                    map.remove(key);
                }
            }
            check(&tree);
            assert_eq!(all(&tree), map.clone().into_iter().collect::<Vec<_>>());
        }
        check(&snap);
        assert_eq!(all(&snap), before.into_iter().collect::<Vec<_>>());
    }

    /// Keys of 16 random bytes, and keys of a name and a number, as tables
    /// hold them.
    fn shapes(n: usize) -> [Vec<Vec<u8>>; 2] {
        let mut rng = Rng::new(5);
        let random = (0..n)
            .map(|_| {
                let mut k = vec![0u8; 16];
                rng.fill(&mut k);
                k
            })
            .collect();
        let named = (0..n)
            .map(|i| format!("item-{i:08}").into_bytes())
            .collect();
        [random, named]
    }

    /// A read compares the key it looks for with about one key held: the
    /// heads place it in each node, and the leaf's entry is read whole only
    /// to know that it is the key. A walk that compared keys in each node
    /// would wait on a line of memory for each comparison.
    #[test]
    fn a_read_compares_about_one_key() {
        for keys in shapes(62_500) {
            let mut tree = Tree::default();
            let mut ledger = Ledger::default();
            for k in &keys {
                tree.put(k, b"v", &mut ledger);
            }
            tally::take();
            for k in &keys {
                assert!(tree.get(k).is_some());
            }
            let probes = tally::take().probes as f64 / keys.len() as f64;
            assert!(probes <= 1.5, "{probes:.2} keys compared a read");
        }
    }

    /// A copy of an inner node reads every child's count before it raises
    /// any, and its drop reads them before it lowers any: the counts' lines
    /// come in together instead of one locked operation after another
    /// waiting on memory.
    #[test]
    fn an_inner_node_reads_its_childrens_counts_first() {
        let mut tree = Tree::default();
        let mut ledger = Ledger::default();
        for n in 0..10_000u32 {
            tree.put(format!("{n:08}").as_bytes(), b"v", &mut ledger);
        }
        let snap = tree.clone();
        tally::take();
        tree.put(b"00005000", b"w", &mut ledger);
        let copied = tally::take();
        assert!(copied.inners >= 1, "{copied:?}");
        assert_eq!(copied.touched, copied.counts, "{copied:?}");
        drop(snap);
        let dropped = tally::take();
        assert_eq!(dropped.touched, copied.counts, "{dropped:?}");
    }
}
