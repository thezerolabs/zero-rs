//! An ordered tree of bytes whose nodes are shared by reference count and
//! copied the first time they are written after a snapshot.
//!
//! A snapshot is a clone of the root: one reference count. A write copies
//! the nodes on its path that a snapshot still shares, and only those, so
//! writes between two snapshots copy each node at most once.
//!
//! A leaf holds its keys and its short values in one buffer of bytes, so
//! copying a leaf is copying two blocks of bytes, and no reference count is
//! touched for them. A value longer than [`SHORT`] bytes is a shared buffer
//! of its own, so copying a leaf never copies a long value. Inner nodes
//! hold their separators as [`SmallBytes`].

use std::ops::{Bound, Range};
use std::sync::Arc;

use zr_base::SmallBytes;
use zr_core::KeyRange;

/// The most entries of a leaf, and children of an inner node.
const MAX: usize = 32;

/// A node with fewer than this is merged with a neighbour when the two fit
/// in one.
const MIN: usize = MAX / 4;

/// The longest value held in a leaf's own bytes.
const SHORT: usize = 64;

/// The mark, in where an entry ends, of a long value: the entry then holds
/// the index of the value in [`Leaf::long`], four bytes, little-endian.
const LONG: u32 = 1 << 31;

/// The room a copy of a leaf keeps for one more entry, since a copy is made
/// to be written.
const ROOM: usize = 2 * SHORT;

/// The entries of a leaf, in the order of their keys.
#[derive(Default)]
struct Leaf {
    /// Each entry's key, then its value or the index of its long value,
    /// from where the entry before it ends.
    bytes: Vec<u8>,
    /// For each entry: where its key ends in `bytes`, and where the entry
    /// ends, marked [`LONG`] if its value is long.
    ends: Vec<[u32; 2]>,
    /// The long values, in no order.
    long: Vec<Arc<[u8]>>,
}

/// What an entry holds after its key.
enum Held<'a> {
    /// A short value.
    Short(&'a [u8]),
    /// The index of a long value.
    Long([u8; 4]),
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
    /// Held in the leaf's bytes if it is short, else copied into a buffer
    /// of its own.
    Bytes(&'a [u8]),
    /// A long value's buffer, shared.
    Long(Arc<[u8]>),
}

impl Clone for Leaf {
    fn clone(&self) -> Leaf {
        let mut bytes = Vec::with_capacity(self.bytes.len() + ROOM);
        bytes.extend_from_slice(&self.bytes);
        let mut ends = Vec::with_capacity(self.ends.len() + 1);
        ends.extend_from_slice(&self.ends);
        Leaf {
            bytes,
            ends,
            long: self.long.clone(),
        }
    }
}

/// The index a long value's entry holds.
fn index(held: &[u8]) -> usize {
    let mut four = [0; 4];
    four.copy_from_slice(held);
    u32::from_le_bytes(four) as usize
}

/// A place in a leaf's bytes, as its ends hold it.
fn offset(n: usize) -> u32 {
    u32::try_from(n)
        .ok()
        .filter(|n| n & LONG == 0)
        .expect("a leaf holds less than 2 GiB")
}

impl Leaf {
    fn len(&self) -> usize {
        self.ends.len()
    }

    /// Where entry `i` starts in `bytes`; at `len`, where the last ends.
    fn start(&self, i: usize) -> usize {
        match i {
            0 => 0,
            _ => (self.ends[i - 1][1] & !LONG) as usize,
        }
    }

    fn key(&self, i: usize) -> &[u8] {
        &self.bytes[self.start(i)..self.ends[i][0] as usize]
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
            (held, false) => Value::Bytes(held),
            (held, true) => Value::Long(Arc::clone(&self.long[index(held)])),
        }
    }

    /// The bytes of the keys and values of the entries in `range`.
    fn weight(&self, range: Range<usize>) -> usize {
        range.map(|i| self.key(i).len() + self.val(i).len()).sum()
    }

    /// The first entry whose key `before` is false of, `before` being true
    /// of the keys up to some entry and false of the rest.
    fn partition_point(&self, before: impl Fn(&[u8]) -> bool) -> usize {
        let (mut lo, mut hi) = (0, self.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            #[cfg(test)]
            tally::probe();
            if before(self.key(mid)) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    fn search(&self, key: &[u8]) -> Result<usize, usize> {
        let i = self.partition_point(|k| k < key);
        #[cfg(test)]
        if i < self.len() {
            tally::probe();
        }
        if i < self.len() && self.key(i) == key {
            Ok(i)
        } else {
            Err(i)
        }
    }

    /// Takes `value` in: what its entry holds for it, the value itself if
    /// it is short, else the index of its buffer, now among the long values.
    fn hold<'a>(&mut self, value: Value<'a>) -> Held<'a> {
        let buffer = match value {
            Value::Bytes(v) if v.len() <= SHORT => return Held::Short(v),
            Value::Bytes(v) => Arc::from(v),
            Value::Long(buffer) => buffer,
        };
        let at = offset(self.long.len()).to_le_bytes();
        self.long.push(buffer);
        Held::Long(at)
    }

    /// Moves the ends of the entries from `i` on by `by` bytes, forward or
    /// back.
    fn shift(&mut self, i: usize, by: u32, forward: bool) {
        for end in &mut self.ends[i..] {
            if forward {
                end[0] += by;
                end[1] += by;
            } else {
                end[0] -= by;
                end[1] -= by;
            }
        }
    }

    /// Puts an entry at `i`, before the one there now.
    fn insert(&mut self, i: usize, key: &[u8], value: Value<'_>) {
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
        // The marks stay clear of the sums: every place is below 2 GiB.
        self.shift(i, offset(add), true);
        let ends = [offset(at + key.len()), offset(at + add) | held.mark()];
        self.ends.insert(i, ends);
    }

    /// Puts an entry after the last.
    fn push(&mut self, key: &[u8], value: Value<'_>) {
        self.insert(self.len(), key, value);
    }

    /// Puts `value` in place of entry `i`'s. Returns the length of the
    /// value it replaced.
    fn set(&mut self, i: usize, value: &[u8]) -> usize {
        let old = self.val(i).len();
        let [key_end, end] = self.ends[i];
        let (from, to) = (key_end as usize, (end & !LONG) as usize);
        if end & LONG != 0 {
            let at = index(&self.bytes[from..to]);
            if value.len() > SHORT {
                // A long value in place of a long value: the entry keeps
                // its index.
                self.long[at] = Arc::from(value);
                return old;
            }
            self.drop_long(at);
        } else if value.len() == to - from {
            // A value of the same length, as a counter's lanes are: in
            // place.
            self.bytes[from..to].copy_from_slice(value);
            return old;
        }
        let held = self.hold(Value::Bytes(value));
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
    fn remove(&mut self, i: usize) {
        let (from, to) = (self.start(i), self.start(i + 1));
        let (held, long) = self.held(i);
        if long {
            let gone = index(held);
            self.drop_long(gone);
        }
        self.bytes.drain(from..to);
        self.ends.remove(i);
        self.shift(i, offset(to - from), false);
    }

    /// Lets long value `gone` go: the last long value takes its index.
    fn drop_long(&mut self, gone: usize) {
        let last = self.long.len() - 1;
        self.long.swap_remove(gone);
        if gone == last {
            return;
        }
        for j in 0..self.len() {
            let [key_end, end] = self.ends[j];
            if end & LONG == 0 {
                continue;
            }
            let held = key_end as usize..(end & !LONG) as usize;
            if index(&self.bytes[held.clone()]) == last {
                self.bytes[held].copy_from_slice(&offset(gone).to_le_bytes());
                return;
            }
        }
        unreachable!("every long value is held by an entry");
    }

    /// Takes the entries from `lo` to `hi` out.
    fn drain(&mut self, lo: usize, hi: usize) {
        for i in (lo..hi).rev() {
            self.remove(i);
        }
    }

    /// The entries in `range`, in a leaf of their own.
    fn copy_of(&self, range: Range<usize>) -> Leaf {
        let mut leaf = Leaf {
            bytes: Vec::with_capacity(self.start(range.end) - self.start(range.start) + ROOM),
            ends: Vec::with_capacity(range.len() + 1),
            long: Vec::new(),
        };
        for i in range {
            leaf.push(self.key(i), self.value(i));
        }
        leaf
    }

    /// Splits the leaf at entry `at`: it keeps the entries before, and
    /// returns the rest.
    fn split_off(&mut self, at: usize) -> Leaf {
        let right = self.copy_of(at..self.len());
        *self = self.copy_of(0..at);
        right
    }

    /// Takes every entry of `right`, whose keys all follow its own.
    fn extend(&mut self, right: &Leaf) {
        for i in 0..right.len() {
            self.push(right.key(i), right.value(i));
        }
    }
}

#[derive(Clone)]
enum Node {
    Leaf(Leaf),
    /// `keys[i]` is at most every key of `kids[i + 1]` and above every key
    /// of `kids[i]`, so `keys.len() == kids.len() - 1`.
    Inner {
        keys: Vec<SmallBytes>,
        kids: Vec<Arc<Node>>,
    },
}

impl Node {
    fn size(&self) -> usize {
        match self {
            Node::Leaf(leaf) => leaf.len(),
            Node::Inner { kids, .. } => kids.len(),
        }
    }
}

fn child(keys: &[SmallBytes], key: &[u8]) -> usize {
    keys.partition_point(|k| {
        #[cfg(test)]
        tally::probe();
        k.as_slice() <= key
    })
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

    pub(crate) fn get(&self, key: &[u8]) -> Option<&[u8]> {
        let mut node = self.root.as_deref()?;
        loop {
            match node {
                Node::Leaf(leaf) => return leaf.search(key).ok().map(|i| leaf.val(i)),
                Node::Inner { keys, kids } => node = &kids[child(keys, key)],
            }
        }
    }

    /// Puts `value` under `key`.
    pub(crate) fn put(&mut self, key: &[u8], value: &[u8]) {
        let added = key.len() + value.len();
        let Some(root) = self.root.as_mut() else {
            let mut leaf = Leaf::default();
            leaf.push(key, Value::Bytes(value));
            self.root = Some(Arc::new(Node::Leaf(leaf)));
            self.len = 1;
            self.bytes = added;
            return;
        };
        let (old, split) = insert(root, key, value);
        match old {
            Some(old) => self.bytes = self.bytes + added - key.len() - old,
            None => {
                self.len += 1;
                self.bytes += added;
            }
        }
        if let Some((sep, right)) = split {
            let left = self.root.take().expect("a root that split");
            self.root = Some(Arc::new(Node::Inner {
                keys: vec![sep],
                kids: vec![left, right],
            }));
        }
    }

    /// Deletes `key`. Returns whether it was there.
    pub(crate) fn delete(&mut self, key: &[u8]) -> bool {
        let Some(old) = self.get(key).map(<[u8]>::len) else {
            return false;
        };
        let root = self.root.as_mut().expect("a key found has a root");
        remove(root, key);
        self.len -= 1;
        self.bytes -= key.len() + old;
        self.settle();
        true
    }

    /// Deletes every key from `from`, included, to `to`, not included.
    /// Returns how many it deleted.
    pub(crate) fn delete_range(&mut self, from: &[u8], to: &[u8]) -> usize {
        if from >= to {
            return 0;
        }
        let mut any = false;
        self.range(KeyRange::between(from, to), 1, &mut |_, _| any = true);
        if !any {
            return 0;
        }
        let root = self.root.as_mut().expect("a key found has a root");
        let (count, bytes) = remove_range(root, from, to);
        self.len -= count;
        self.bytes -= bytes;
        self.settle();
        count
    }

    /// Takes a root left with one child or none down.
    fn settle(&mut self) {
        loop {
            match self.root.as_deref() {
                Some(Node::Inner { kids, .. }) if kids.len() == 1 => {
                    let only = kids[0].clone();
                    self.root = Some(only);
                }
                Some(node) if node.size() == 0 => self.root = None,
                _ => return,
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
                Bound::Included(s) => leaf.partition_point(|k| k < s),
                Bound::Excluded(s) => leaf.partition_point(|k| k <= s),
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
        Node::Inner { keys, kids } => {
            let first = match range.start() {
                Bound::Included(s) | Bound::Excluded(s) => child(keys, s),
                Bound::Unbounded => 0,
            };
            for kid in &kids[first..] {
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
                Bound::Included(e) => leaf.partition_point(|k| k <= e),
                Bound::Excluded(e) => leaf.partition_point(|k| k < e),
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
        Node::Inner { keys, kids } => {
            let last = match range.end() {
                Bound::Included(e) => keys.partition_point(|k| k.as_slice() <= e),
                Bound::Excluded(e) => keys.partition_point(|k| k.as_slice() < e),
                Bound::Unbounded => keys.len(),
            };
            for kid in kids[..=last].iter().rev() {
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

/// `node`, to be written: copied first if a snapshot shares it.
fn write(node: &mut Arc<Node>) -> &mut Node {
    // No node has a weak reference, so `make_mut` copies exactly when
    // another holds it; a plain load of the count, which the timings of
    // the tests can bear, where `get_mut` would take the count's line.
    #[cfg(test)]
    if Arc::strong_count(node) > 1 {
        tally::copied(node);
    }
    Arc::make_mut(node)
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
        /// Keys whose own bytes a search compared with the key it looks for.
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

    pub(super) fn copied(node: &Node) {
        let mut t = TALLY.get();
        match node {
            Node::Leaf(leaf) => {
                t.leaves += 1;
                t.counts += leaf.long.len() as u64;
                t.bytes += leaf.bytes.len() as u64;
            }
            Node::Inner { kids, .. } => {
                t.inners += 1;
                t.counts += kids.len() as u64;
            }
        }
        TALLY.set(t);
    }

    pub(super) fn probe() {
        let mut t = TALLY.get();
        t.probes += 1;
        TALLY.set(t);
    }
}

/// Puts `value` under `key` below `node`. Returns the length of the value it
/// replaced, and the right half if the node split.
fn insert(node: &mut Arc<Node>, key: &[u8], value: &[u8]) -> (Option<usize>, Split) {
    match write(node) {
        Node::Leaf(leaf) => match leaf.search(key) {
            Ok(i) => (Some(leaf.set(i, value)), None),
            Err(i) => {
                leaf.insert(i, key, Value::Bytes(value));
                if leaf.len() <= MAX {
                    return (None, None);
                }
                let right = leaf.split_off(leaf.len() / 2);
                let sep = SmallBytes::copy_from_slice(right.key(0));
                (None, Some((sep, Arc::new(Node::Leaf(right)))))
            }
        },
        Node::Inner { keys, kids } => {
            let i = child(keys, key);
            let (old, split) = insert(&mut kids[i], key, value);
            let Some((sep, right)) = split else {
                return (old, None);
            };
            keys.insert(i, sep);
            kids.insert(i + 1, right);
            if kids.len() <= MAX {
                return (old, None);
            }
            let half = kids.len() / 2;
            let right_kids = kids.split_off(half);
            let right_keys = keys.split_off(half);
            let sep = keys.pop().expect("an inner node that split has separators");
            let right = Node::Inner {
                keys: right_keys,
                kids: right_kids,
            };
            (old, Some((sep, Arc::new(right))))
        }
    }
}

/// Removes `key`, which is there, below `node`.
fn remove(node: &mut Arc<Node>, key: &[u8]) {
    match write(node) {
        Node::Leaf(leaf) => {
            if let Ok(i) = leaf.search(key) {
                leaf.remove(i);
            }
        }
        Node::Inner { keys, kids } => {
            let i = child(keys, key);
            remove(&mut kids[i], key);
            repair(keys, kids);
        }
    }
}

/// Removes the keys from `from` to `to` below `node`. Returns how many, and
/// their bytes.
fn remove_range(node: &mut Arc<Node>, from: &[u8], to: &[u8]) -> (usize, usize) {
    match write(node) {
        Node::Leaf(leaf) => {
            let lo = leaf.partition_point(|k| k < from);
            let hi = leaf.partition_point(|k| k < to);
            let bytes = leaf.weight(lo..hi);
            leaf.drain(lo, hi);
            (hi - lo, bytes)
        }
        Node::Inner { keys, kids } => {
            let lo = child(keys, from);
            // The last child that may hold a key below `to`.
            let hi = keys.partition_point(|k| k.as_slice() < to);
            let (mut count, mut bytes) = (0, 0);
            // Children wholly inside the range go at once.
            if hi > lo + 1 {
                for kid in &kids[lo + 1..hi] {
                    let (c, b) = measure(kid);
                    count += c;
                    bytes += b;
                }
                kids.drain(lo + 1..hi);
                keys.drain(lo..hi - 1);
            }
            let (c, b) = remove_range(&mut kids[lo], from, to);
            count += c;
            bytes += b;
            if hi > lo {
                let (c, b) = remove_range(&mut kids[lo + 1], from, to);
                count += c;
                bytes += b;
            }
            repair(keys, kids);
            (count, bytes)
        }
    }
}

/// How many entries are below `node`, and their bytes.
fn measure(node: &Node) -> (usize, usize) {
    match node {
        Node::Leaf(leaf) => (leaf.len(), leaf.weight(0..leaf.len())),
        Node::Inner { kids, .. } => kids.iter().fold((0, 0), |(c, b), kid| {
            let (kc, kb) = measure(kid);
            (c + kc, b + kb)
        }),
    }
}

/// Removes empty children and merges small ones with a neighbour they fit
/// beside.
fn repair(keys: &mut Vec<SmallBytes>, kids: &mut Vec<Arc<Node>>) {
    let mut i = 0;
    while i < kids.len() {
        if kids[i].size() == 0 {
            kids.remove(i);
            if !keys.is_empty() {
                keys.remove(i.saturating_sub(1));
            }
            continue;
        }
        if i + 1 < kids.len()
            && (kids[i].size() < MIN || kids[i + 1].size() < MIN)
            && kids[i].size() + kids[i + 1].size() <= MAX
            && kids[i + 1].size() > 0
        {
            let right = kids.remove(i + 1);
            let sep = keys.remove(i);
            merge(&mut kids[i], right, sep);
            continue;
        }
        i += 1;
    }
}

fn merge(left: &mut Arc<Node>, right: Arc<Node>, sep: SmallBytes) {
    match (write(left), &*right) {
        (Node::Leaf(left), Node::Leaf(right)) => left.extend(right),
        (Node::Inner { keys, kids }, Node::Inner { .. }) => {
            let mut right = Arc::unwrap_or_clone(right);
            let Node::Inner {
                keys: rk,
                kids: rkids,
            } = &mut right
            else {
                unreachable!("matched as inner");
            };
            keys.push(sep);
            keys.append(rk);
            kids.append(rkids);
        }
        _ => unreachable!("siblings are at one depth"),
    }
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

    /// Checks the tree's shape: separators order the children, leaves are
    /// at one depth, no node is empty but an empty root.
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
                                assert_eq!(held.len(), 4);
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
                    longs.sort_unstable();
                    let each: Vec<usize> = (0..leaf.long.len()).collect();
                    assert_eq!(longs, each, "each long value held by one entry");
                    leaves.push(depth);
                }
                Node::Inner { keys, kids } => {
                    assert_eq!(keys.len() + 1, kids.len());
                    for (i, kid) in kids.iter().enumerate() {
                        let klo = if i == 0 {
                            lo
                        } else {
                            Some(keys[i - 1].as_slice())
                        };
                        let khi = if i == keys.len() {
                            hi
                        } else {
                            Some(keys[i].as_slice())
                        };
                        walk(kid, klo, khi, depth + 1, leaves);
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
        for seed in 0..40 {
            let mut rng = Rng::new(seed);
            let space = [20, 300, 3000][seed as usize % 3];
            let mut tree = Tree::default();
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
                        tree.put(&k, &v);
                        map.insert(k, v);
                    }
                    11..=14 => {
                        let k = key(&mut rng, space);
                        assert_eq!(tree.delete(&k), map.remove(&k).is_some());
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
                        assert_eq!(tree.delete_range(&a, &b), gone.len());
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
        for n in 0..20_000u32 {
            tree.put(format!("{n:08}").as_bytes(), b"v");
        }
        let snap = tree.clone();
        assert_eq!(tree.delete_range(b"00000100", b"00019900"), 19_800);
        check(&tree);
        assert_eq!(tree.len(), 200);
        assert_eq!(tree.delete_range(b"", b"\xff"), 200);
        assert_eq!(tree.len(), 0);
        assert!(tree.root.is_none());
        check(&snap);
        assert_eq!(snap.len(), 20_000);
        assert_eq!(snap.get(b"00010000"), Some(&b"v"[..]));
    }

    #[test]
    fn a_write_after_a_snapshot_copies_only_its_path() {
        let mut tree = Tree::default();
        for n in 0..10_000u32 {
            tree.put(format!("{n:08}").as_bytes(), b"v");
        }
        let snap = tree.clone();
        tree.put(b"00005000", b"w");
        let (Some(a), Some(b)) = (tree.root.as_deref(), snap.root.as_deref()) else {
            panic!("roots");
        };
        let (Node::Inner { kids: ka, .. }, Node::Inner { kids: kb, .. }) = (a, b) else {
            panic!("inner roots");
        };
        let shared = ka.iter().zip(kb).filter(|(x, y)| Arc::ptr_eq(x, y)).count();
        assert_eq!(shared, ka.len() - 1, "all but the written child are shared");
        assert_eq!(snap.get(b"00005000"), Some(&b"v"[..]));
        assert_eq!(tree.get(b"00005000"), Some(&b"w"[..]));
    }

    /// A leaf copied by a write after a snapshot holds its short values in
    /// its own bytes and shares its long ones: no long value is copied, and
    /// the snapshot keeps every value it had.
    #[test]
    fn a_copied_leaf_shares_its_long_values() {
        let mut tree = Tree::default();
        let mut map = Map::new();
        let long = [7u8; 200];
        for n in 0..8u32 {
            let key = format!("{n:08}").into_bytes();
            let value = if n % 2 == 0 { &long[..] } else { b"short" };
            tree.put(&key, value);
            map.insert(key, value.to_vec());
        }
        let before = map.clone();
        let snap = tree.clone();
        tree.put(b"00000001", b"other");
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
                    tree.put(key, value);
                    map.insert(key.to_vec(), value.to_vec());
                }
                None => {
                    assert!(tree.delete(key));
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
            for k in &keys {
                tree.put(k, b"v");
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
        for n in 0..10_000u32 {
            tree.put(format!("{n:08}").as_bytes(), b"v");
        }
        let snap = tree.clone();
        tally::take();
        tree.put(b"00005000", b"w");
        let copied = tally::take();
        assert!(copied.inners >= 1, "{copied:?}");
        assert_eq!(copied.touched, copied.counts, "{copied:?}");
        drop(snap);
        let dropped = tally::take();
        assert_eq!(dropped.touched, copied.counts, "{dropped:?}");
    }
}
