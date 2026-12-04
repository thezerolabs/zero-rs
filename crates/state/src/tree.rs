//! An ordered tree of bytes whose nodes are shared by reference count and
//! copied the first time they are written after a snapshot.
//!
//! A snapshot is a clone of the root: one reference count. A write copies
//! the nodes on its path that a snapshot still shares, and only those, so
//! writes between two snapshots copy each node at most once.
//!
//! Short keys and values are held in the nodes themselves
//! ([`SmallBytes`]); longer ones are shared buffers, so copying a node never
//! copies a long value.

use std::ops::Bound;
use std::sync::Arc;

use zr_base::SmallBytes;
use zr_core::KeyRange;

/// The most entries of a leaf, and children of an inner node.
const MAX: usize = 32;

/// A node with fewer than this is merged with a neighbour when the two fit
/// in one.
const MIN: usize = MAX / 4;

#[derive(Clone)]
enum Node {
    Leaf {
        keys: Vec<SmallBytes>,
        vals: Vec<SmallBytes>,
    },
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
            Node::Leaf { keys, .. } => keys.len(),
            Node::Inner { kids, .. } => kids.len(),
        }
    }
}

fn child(keys: &[SmallBytes], key: &[u8]) -> usize {
    keys.partition_point(|k| k.as_slice() <= key)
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
                Node::Leaf { keys, vals } => {
                    return keys
                        .binary_search_by(|k| k.as_slice().cmp(key))
                        .ok()
                        .map(|i| vals[i].as_slice());
                }
                Node::Inner { keys, kids } => node = &kids[child(keys, key)],
            }
        }
    }

    /// Puts `value` under `key`.
    pub(crate) fn put(&mut self, key: &[u8], value: SmallBytes) {
        let added = key.len() + value.len();
        let Some(root) = self.root.as_mut() else {
            self.root = Some(Arc::new(Node::Leaf {
                keys: vec![SmallBytes::copy_from_slice(key)],
                vals: vec![value],
            }));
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
        Node::Leaf { keys, vals } => {
            let first = match range.start() {
                Bound::Included(s) => keys.partition_point(|k| k.as_slice() < s),
                Bound::Excluded(s) => keys.partition_point(|k| k.as_slice() <= s),
                Bound::Unbounded => 0,
            };
            for (k, v) in keys[first..].iter().zip(&vals[first..]) {
                if !below_end(k.as_slice(), range.end()) {
                    return Flow::End;
                }
                if *left == 0 {
                    return Flow::More;
                }
                *left -= 1;
                visit(k.as_slice(), v.as_slice());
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
        Node::Leaf { keys, vals } => {
            let end = match range.end() {
                Bound::Included(e) => keys.partition_point(|k| k.as_slice() <= e),
                Bound::Excluded(e) => keys.partition_point(|k| k.as_slice() < e),
                Bound::Unbounded => keys.len(),
            };
            for (k, v) in keys[..end].iter().zip(&vals[..end]).rev() {
                if !above_start(k.as_slice(), range.start()) {
                    return Flow::End;
                }
                if *left == 0 {
                    return Flow::More;
                }
                *left -= 1;
                visit(k.as_slice(), v.as_slice());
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

/// Puts `value` under `key` below `node`. Returns the length of the value it
/// replaced, and the right half if the node split.
fn insert(node: &mut Arc<Node>, key: &[u8], value: SmallBytes) -> (Option<usize>, Split) {
    match Arc::make_mut(node) {
        Node::Leaf { keys, vals } => match keys.binary_search_by(|k| k.as_slice().cmp(key)) {
            Ok(i) => {
                let old = vals[i].len();
                vals[i] = value;
                (Some(old), None)
            }
            Err(i) => {
                keys.insert(i, SmallBytes::copy_from_slice(key));
                vals.insert(i, value);
                if keys.len() <= MAX {
                    return (None, None);
                }
                let half = keys.len() / 2;
                let right_keys = keys.split_off(half);
                let right_vals = vals.split_off(half);
                let sep = right_keys[0].clone();
                let right = Node::Leaf {
                    keys: right_keys,
                    vals: right_vals,
                };
                (None, Some((sep, Arc::new(right))))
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
    match Arc::make_mut(node) {
        Node::Leaf { keys, vals } => {
            if let Ok(i) = keys.binary_search_by(|k| k.as_slice().cmp(key)) {
                keys.remove(i);
                vals.remove(i);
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
    match Arc::make_mut(node) {
        Node::Leaf { keys, vals } => {
            let lo = keys.partition_point(|k| k.as_slice() < from);
            let hi = keys.partition_point(|k| k.as_slice() < to);
            let bytes = keys[lo..hi]
                .iter()
                .zip(&vals[lo..hi])
                .map(|(k, v)| k.len() + v.len())
                .sum();
            keys.drain(lo..hi);
            vals.drain(lo..hi);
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
        Node::Leaf { keys, vals } => (
            keys.len(),
            keys.iter().zip(vals).map(|(k, v)| k.len() + v.len()).sum(),
        ),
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
    let right = Arc::unwrap_or_clone(right);
    match (Arc::make_mut(left), right) {
        (Node::Leaf { keys, vals }, Node::Leaf { keys: rk, vals: rv }) => {
            keys.extend(rk);
            vals.extend(rv);
        }
        (
            Node::Inner { keys, kids },
            Node::Inner {
                keys: rk,
                kids: rkids,
            },
        ) => {
            keys.push(sep);
            keys.extend(rk);
            kids.extend(rkids);
        }
        _ => unreachable!("siblings are at one depth"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use zr_base::Rng;

    use super::*;

    /// The map a test keeps beside a tree.
    type Map = BTreeMap<Vec<u8>, Vec<u8>>;

    fn value(v: &[u8]) -> SmallBytes {
        SmallBytes::copy_from_slice(v)
    }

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
                Node::Leaf { keys, vals } => {
                    assert_eq!(keys.len(), vals.len());
                    for w in keys.windows(2) {
                        assert!(w[0].as_slice() < w[1].as_slice());
                    }
                    for k in keys {
                        assert!(lo.is_none_or(|lo| k.as_slice() >= lo));
                        assert!(hi.is_none_or(|hi| k.as_slice() < hi));
                    }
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
                        let mut v = vec![0u8; rng.below(60) as usize];
                        rng.fill(&mut v);
                        tree.put(&k, value(&v));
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
            tree.put(format!("{n:08}").as_bytes(), value(b"v"));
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
            tree.put(format!("{n:08}").as_bytes(), value(b"v"));
        }
        let snap = tree.clone();
        tree.put(b"00005000", value(b"w"));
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
}
