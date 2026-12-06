//! What a write into a table's tree is made of, at the sizes the store's
//! paths use: the time of each step and how many of each a write takes,
//! beside what the machine and the standard library's ordered map take for
//! the same work. Printed only; with `ZR_TABLES_TIMING` set in a release
//! build it runs at up to a million keys, else small, so that the code is
//! kept working.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zr_base::Rng;

use super::tally::{self, Tally};
use super::{Node, Tree};
use crate::ledger::Ledger;

fn long() -> bool {
    std::env::var_os("ZR_TABLES_TIMING").is_some() && !cfg!(debug_assertions)
}

fn ns(took: Duration, n: usize) -> f64 {
    took.as_nanos() as f64 / n as f64
}

/// `n` keys of 16 random bytes.
fn keys(seed: u64, n: usize) -> Vec<[u8; 16]> {
    let mut rng = Rng::new(seed);
    (0..n)
        .map(|_| {
            let mut k = [0u8; 16];
            rng.fill(&mut k);
            k
        })
        .collect()
}

/// `0..n` in a random order.
fn shuffled(rng: &mut Rng, n: usize) -> Vec<u32> {
    let mut v: Vec<u32> = (0..n as u32).collect();
    for i in (1..n).rev() {
        let j = rng.below(i as u64 + 1) as usize;
        v.swap(i, j);
    }
    v
}

/// The nanoseconds of a load whose address the load before it gave, over
/// `bytes` of memory: a walk along one random cycle through all of it.
fn chase(bytes: usize, steps: usize) -> f64 {
    let n = bytes / 4;
    let mut next: Vec<u32> = (0..n as u32).collect();
    let mut rng = Rng::new(3);
    // Sattolo's shuffle: one cycle through every slot.
    for i in (1..n).rev() {
        let j = rng.below(i as u64) as usize;
        next.swap(i, j);
    }
    let mut at = 0u32;
    let start = Instant::now();
    for _ in 0..steps {
        at = next[at as usize];
    }
    black_box(at);
    ns(start.elapsed(), steps)
}

/// The nanoseconds of a copy of `len` bytes from a place picked at random
/// in 64 MiB, into a buffer kept; and of the same into a new buffer, its
/// allocation and later its release counted in.
fn copies(len: usize, n: usize) -> (f64, f64) {
    let pool = vec![5u8; 64 << 20];
    let mut rng = Rng::new(4);
    let places: Vec<usize> = (0..n)
        .map(|_| rng.below((pool.len() - len) as u64) as usize)
        .collect();
    let mut buf = vec![0u8; len];
    let start = Instant::now();
    for &at in &places {
        buf.copy_from_slice(&pool[at..at + len]);
        black_box(&buf);
    }
    let kept = ns(start.elapsed(), n);
    let mut ring: Vec<Vec<u8>> = Vec::with_capacity(1000);
    let start = Instant::now();
    for (i, &at) in places.iter().enumerate() {
        let v = pool[at..at + len].to_vec();
        if ring.len() < 1000 {
            ring.push(v);
        } else {
            ring[i % 1000] = v;
        }
    }
    drop(ring);
    (kept, ns(start.elapsed(), n))
}

/// Each level of the tree from the root: its nodes, their bytes on the
/// heap, and their entries or children.
fn shape(tree: &Tree) -> Vec<(usize, usize, usize)> {
    fn walk(node: &Node, depth: usize, levels: &mut Vec<(usize, usize, usize)>) {
        if levels.len() <= depth {
            levels.push((0, 0, 0));
        }
        let own = 2 * size_of::<usize>() + size_of::<Node>();
        let heap = match node {
            Node::Leaf(leaf) => {
                leaf.bytes.capacity() + leaf.long.capacity() * size_of::<Arc<[u8]>>()
            }
            Node::Inner(inner) => inner.seps.capacity(),
        };
        let level = &mut levels[depth];
        level.0 += 1;
        level.1 += own + heap;
        level.2 += node.size();
        if let Node::Inner(inner) = node {
            for i in 0..inner.len {
                walk(inner.kid(i), depth + 1, levels);
            }
        }
    }
    let mut levels = Vec::new();
    if let Some(root) = tree.root.as_deref() {
        walk(root, 0, &mut levels);
    }
    levels
}

/// The leaf `key` is in and the inner node above it.
fn last_two<'a>(tree: &'a Tree, key: &[u8]) -> (&'a Arc<Node>, &'a Arc<Node>) {
    let mut parent = tree.root.as_ref().expect("a tree with a root");
    let mut node = parent;
    loop {
        match &**node {
            Node::Leaf(_) => return (parent, node),
            Node::Inner(inner) => {
                parent = node;
                node = inner.kid(inner.child(key));
            }
        }
    }
}

fn per(t: Tally, writes: usize) -> String {
    let w = writes as f64;
    format!(
        "{:.3} leaves ({:.0} bytes of entries) and {:.3} inner nodes copied, {:.2} counts raised \
         ({:.2} read first)",
        t.leaves as f64 / w,
        t.bytes as f64 / w,
        t.inners as f64 / w,
        t.counts as f64 / w,
        t.touched as f64 / w
    )
}

/// One size: its shape, a read, a write in place with no snapshot, a write
/// with a snapshot taken every thousand writes and dropped at the next,
/// the drop timed apart, and each copy a write after a snapshot makes,
/// timed alone; the ordered map of the standard library beside.
fn sweep(n: usize, ops: usize, units: usize) {
    let ks = keys(n as u64, n);
    let mut rng = Rng::new(11);
    let (value, other) = ([7u8; 32], [9u8; 32]);
    let mut tree = Tree::default();
    let mut ledger = Ledger::default();
    for k in &ks {
        tree.put(k, &value, &mut ledger);
    }
    let order = shuffled(&mut rng, n);
    let at = |i: usize| &ks[order[i % n] as usize];
    let levels = shape(&tree);
    let shape_line: Vec<String> = levels
        .iter()
        .map(|(nodes, bytes, size)| {
            format!(
                "{nodes} nodes of {:.1} on average, {} KiB",
                *size as f64 / *nodes as f64,
                bytes / 1024
            )
        })
        .collect();

    tally::take();
    let start = Instant::now();
    let mut found = 0;
    for i in 0..ops {
        found += usize::from(tree.get(at(i)).is_some());
    }
    let get = ns(start.elapsed(), ops);
    assert_eq!(found, ops);
    let compared = tally::take().probes as f64 / ops as f64;

    let start = Instant::now();
    for i in 0..ops {
        tree.put(at(i), if i % 2 == 0 { &other } else { &value }, &mut ledger);
    }
    let put = ns(start.elapsed(), ops);
    let t = tally::take();
    assert_eq!(
        (t.leaves, t.inners, t.counts, t.bytes, t.touched),
        (0, 0, 0, 0, 0),
        "no snapshot, no copy"
    );

    let mut snap: Option<Tree> = None;
    let mut dropping = Duration::ZERO;
    let start = Instant::now();
    for i in 0..ops {
        tree.put(at(i), if i % 2 == 0 { &value } else { &other }, &mut ledger);
        if i % 1000 == 999 {
            let old = snap.replace(tree.clone());
            let t = Instant::now();
            drop(old);
            dropping += t.elapsed();
        }
    }
    let cow = ns(start.elapsed(), ops);
    let copied = tally::take();
    let dropping = ns(dropping, ops);

    // Each copy alone, from a place picked at random: the walk down to a
    // leaf, the same and a copy of the leaf, the same and a copy of the
    // inner node above it; then the drop of the copies.
    let picks: Vec<&[u8; 16]> = (0..units)
        .map(|_| &ks[rng.below(n as u64) as usize])
        .collect();
    let start = Instant::now();
    for k in &picks {
        black_box(last_two(&tree, &k[..]));
    }
    let walk = ns(start.elapsed(), units);
    let mut leaves: Vec<Node> = Vec::with_capacity(units);
    let start = Instant::now();
    for k in &picks {
        leaves.push((**last_two(&tree, &k[..]).1).clone());
    }
    let leaf_copy = ns(start.elapsed(), units) - walk;
    let mut inners: Vec<Node> = Vec::with_capacity(units);
    let start = Instant::now();
    for k in &picks {
        inners.push((**last_two(&tree, &k[..]).0).clone());
    }
    let inner_copy = ns(start.elapsed(), units) - walk;
    let start = Instant::now();
    drop(leaves);
    let leaf_drop = ns(start.elapsed(), units);
    let start = Instant::now();
    drop(inners);
    let inner_drop = ns(start.elapsed(), units);
    drop(snap);

    let mut map: BTreeMap<[u8; 16], [u8; 32]> = ks.iter().map(|k| (*k, value)).collect();
    let start = Instant::now();
    let mut found = 0;
    for i in 0..ops {
        found += usize::from(map.contains_key(at(i)));
    }
    let map_get = ns(start.elapsed(), ops);
    assert_eq!(found, ops);
    let start = Instant::now();
    for i in 0..ops {
        map.insert(*at(i), if i % 2 == 0 { other } else { value });
    }
    let map_put = ns(start.elapsed(), ops);

    let w = ops as f64;
    let model = put
        + copied.leaves as f64 / w * leaf_copy
        + copied.inners as f64 / w * inner_copy
        + dropping;
    println!(
        "parts of a write, {n} keys of 16 bytes, values of 32, {ops} operations: levels from the \
         root: {}",
        shape_line.join("; ")
    );
    println!(
        "parts of a write, {n} keys: a read {get:.0} ns ({compared:.2} keys compared); a write in place, no snapshot \
         {put:.0} ns; with a snapshot every 1000 writes {cow:.0} ns, of it {dropping:.0} ns \
         dropping the snapshot before; a write copied {}; alone, at random: the walk to a leaf \
         {walk:.0} ns, a leaf's copy {leaf_copy:.0} ns and its drop {leaf_drop:.0} ns, an inner \
         node's copy {inner_copy:.0} ns and its drop {inner_drop:.0} ns; the write in place, \
         the copies and the drop add up to {model:.0} ns; the standard ordered map: a read \
         {map_get:.0} ns, a write in place {map_put:.0} ns",
        per(copied, ops)
    );
}

/// New keys into a tree of `n`, a snapshot every thousand writes, as the
/// store's write of new keys: the time, the drop, and what a write copied.
fn new_keys(n: usize) {
    let ks = keys(n as u64, n);
    let fresh = keys(n as u64 + 1, n);
    let value = [7u8; 32];
    let mut tree = Tree::default();
    let mut ledger = Ledger::default();
    for k in &ks {
        tree.put(k, &value, &mut ledger);
    }
    tally::take();
    let mut snap: Option<Tree> = None;
    let mut dropping = Duration::ZERO;
    let start = Instant::now();
    for (i, k) in fresh.iter().enumerate() {
        tree.put(&k[..8], &value, &mut ledger);
        if i % 1000 == 999 {
            let old = snap.replace(tree.clone());
            let t = Instant::now();
            drop(old);
            dropping += t.elapsed();
        }
    }
    let each = ns(start.elapsed(), n);
    let copied = tally::take();
    println!(
        "parts of a write, {n} new keys of 8 bytes into {n}, a snapshot every 1000 writes: \
         {each:.0} ns a write, of it {:.0} ns dropping the snapshot before; a write copied {}",
        ns(dropping, n),
        per(copied, n)
    );
}

#[test]
fn the_parts_of_a_write() {
    let long = long();
    let (sizes, ops, units): (&[usize], usize, usize) = if long {
        (&[4096, 62_500, 250_000, 1_000_000], 1_000_000, 20_000)
    } else {
        (&[4096], 20_000, 1000)
    };
    let (memory, steps): (&[usize], usize) = if long {
        (&[256 << 10, 4 << 20, 32 << 20, 256 << 20], 4_000_000)
    } else {
        (&[64 << 10, 1 << 20], 100_000)
    };
    let loads: Vec<String> = memory
        .iter()
        .map(|&bytes| format!("{} KiB {:.1} ns", bytes >> 10, chase(bytes, steps)))
        .collect();
    let (kept, fresh) = copies(1024, units);
    println!(
        "parts of a write, the machine: a load that waits for the one before, over {}; a copy \
         of 1 KiB from a place at random in 64 MiB {kept:.0} ns, into a new buffer {fresh:.0} \
         ns with its allocation and release",
        loads.join(", ")
    );
    for &n in sizes {
        sweep(n, ops.max(n), units);
    }
    new_keys(*sizes.last().expect("a size"));
}
