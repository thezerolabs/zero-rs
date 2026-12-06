//! K-way merging iterator across overlapping level-0 runs and disjoint lower levels.
//!
//! Sources are opened lazily using their manifest bounding keys: a run whose
//! lower bound exceeds the current smallest loaded key is not opened until the
//! merge actually reaches that key. Advancing consumed sources is also deferred
//! until the next call to [`ChangeIter::next`], so early-stopping scans avoid
//! reading unneeded blocks.

use std::cmp::Ordering;
use std::mem;
use std::ops::Bound;
use std::sync::Arc;

use super::back::{BackError, ChangeIter, Entry, FoundBy};
use super::run::OwnedRunIter;
use super::version::{LazyRun, map_run_error};

/// Returns whether the key range `(from, to)` is provably empty.
pub(crate) fn is_empty_range(from: Bound<&[u8]>, to: Bound<&[u8]>) -> bool {
    match (from, to) {
        (Bound::Included(a), Bound::Included(b)) => a > b,
        (Bound::Included(a), Bound::Excluded(b))
        | (Bound::Excluded(a), Bound::Included(b))
        | (Bound::Excluded(a), Bound::Excluded(b)) => a >= b,
        _ => false,
    }
}

/// Returns whether the closed interval `[first, last]` intersects `(from, to)`.
pub(crate) fn range_overlaps(
    first: &[u8],
    last: &[u8],
    from: Bound<&[u8]>,
    to: Bound<&[u8]>,
) -> bool {
    if is_empty_range(from, to) {
        return false;
    }
    let after_start = match from {
        Bound::Unbounded => true,
        Bound::Included(k) => last >= k,
        Bound::Excluded(k) => last > k,
    };
    let before_end = match to {
        Bound::Unbounded => true,
        Bound::Included(k) => first <= k,
        Bound::Excluded(k) => first < k,
    };
    after_start && before_end
}

#[derive(Clone)]
enum OwnedBound {
    Unbounded,
    Included(Vec<u8>),
    Excluded(Vec<u8>),
}

impl OwnedBound {
    fn from_ref(bound: Bound<&[u8]>) -> Self {
        match bound {
            Bound::Unbounded => Self::Unbounded,
            Bound::Included(k) => Self::Included(k.to_vec()),
            Bound::Excluded(k) => Self::Excluded(k.to_vec()),
        }
    }

    fn as_ref(&self) -> Bound<&[u8]> {
        match self {
            Self::Unbounded => Bound::Unbounded,
            Self::Included(k) => Bound::Included(k.as_slice()),
            Self::Excluded(k) => Bound::Excluded(k.as_slice()),
        }
    }
}

fn lower_bound_key(run_first: &[u8], from: Bound<&[u8]>) -> Vec<u8> {
    match from {
        Bound::Included(k) | Bound::Excluded(k) if k > run_first => k.to_vec(),
        _ => run_first.to_vec(),
    }
}

type OwnedEntry = (Vec<u8>, Option<Vec<u8>>);

struct LazyRunIter {
    run: Arc<LazyRun>,
    from: OwnedBound,
    to: OwnedBound,
    found_by: FoundBy,
    iter: Option<OwnedRunIter>,
    done: bool,
}

impl LazyRunIter {
    fn new(run: Arc<LazyRun>, from: OwnedBound, to: OwnedBound, found_by: FoundBy) -> Self {
        Self {
            run,
            from,
            to,
            found_by,
            iter: None,
            done: false,
        }
    }

    fn next_owned(&mut self) -> Result<Option<OwnedEntry>, BackError> {
        if self.done {
            return Ok(None);
        }
        let mut iter = match self.iter.take() {
            Some(iter) => iter,
            None => match self
                .run
                .open_iter(self.from.as_ref(), self.to.as_ref(), self.found_by)
            {
                Ok(iter) => iter,
                Err(e) => {
                    self.done = true;
                    return Err(e);
                }
            },
        };
        match iter.next_entry() {
            Ok(Some((key, val))) => {
                let owned = (key.to_vec(), val.map(<[u8]>::to_vec));
                self.iter = Some(iter);
                Ok(Some(owned))
            }
            Ok(None) => {
                self.done = true;
                Ok(None)
            }
            Err(e) => {
                self.done = true;
                Err(map_run_error(e, self.run.meta(), self.found_by))
            }
        }
    }
}

struct LevelRunIter {
    runs: Vec<Arc<LazyRun>>,
    pos: usize,
    from: OwnedBound,
    to: OwnedBound,
    found_by: FoundBy,
    current: Option<LazyRunIter>,
}

enum Step {
    Entry(OwnedEntry),
    /// Current run finished; the next disjoint run starts at `>= lower` and
    /// remains unopened until the merge reaches that key.
    NextRun(Vec<u8>),
    Done,
}

impl LevelRunIter {
    fn new(runs: Vec<Arc<LazyRun>>, from: OwnedBound, to: OwnedBound, found_by: FoundBy) -> Self {
        Self {
            runs,
            pos: 0,
            from,
            to,
            found_by,
            current: None,
        }
    }

    fn next_unopened(&self) -> Step {
        match self.runs.get(self.pos) {
            Some(next_run) => {
                Step::NextRun(lower_bound_key(next_run.first_key(), self.from.as_ref()))
            }
            None => Step::Done,
        }
    }

    fn poison(&mut self) {
        self.current = None;
        self.pos = self.runs.len();
    }

    fn step(&mut self) -> Result<Step, BackError> {
        if let Some(cur) = &mut self.current {
            return match cur.next_owned() {
                Ok(Some(entry)) => Ok(Step::Entry(entry)),
                Ok(None) => {
                    self.current = None;
                    Ok(self.next_unopened())
                }
                Err(e) => {
                    self.poison();
                    Err(e)
                }
            };
        }
        let Some(run) = self.runs.get(self.pos).cloned() else {
            return Ok(Step::Done);
        };
        self.pos += 1;
        let mut cur = LazyRunIter::new(run, self.from.clone(), self.to.clone(), self.found_by);
        match cur.next_owned() {
            Ok(Some(entry)) => {
                self.current = Some(cur);
                Ok(Step::Entry(entry))
            }
            Ok(None) => Ok(self.next_unopened()),
            Err(e) => {
                self.poison();
                Err(e)
            }
        }
    }
}

enum MergeSource {
    Single(LazyRunIter),
    Level(LevelRunIter),
}

impl MergeSource {
    fn step(&mut self) -> Result<Step, BackError> {
        match self {
            Self::Single(it) => match it.next_owned()? {
                Some(entry) => Ok(Step::Entry(entry)),
                None => Ok(Step::Done),
            },
            Self::Level(it) => it.step(),
        }
    }
}

enum Head {
    /// Underlying file not yet opened; every entry it can yield has `key >= first`.
    Unopened(Vec<u8>),
    /// Next unconsumed entry in memory.
    Loaded(Vec<u8>, Option<Vec<u8>>),
    /// Previous entry consumed; advance before next comparison.
    NeedAdvance,
    /// Source exhausted.
    Done,
}

struct BufferedSource {
    source: MergeSource,
    head: Head,
}

impl BufferedSource {
    fn single(run: Arc<LazyRun>, from: Bound<&[u8]>, to: Bound<&[u8]>, found_by: FoundBy) -> Self {
        let lower = lower_bound_key(run.first_key(), from);
        Self {
            source: MergeSource::Single(LazyRunIter::new(
                run,
                OwnedBound::from_ref(from),
                OwnedBound::from_ref(to),
                found_by,
            )),
            head: Head::Unopened(lower),
        }
    }

    fn level(
        runs: Vec<Arc<LazyRun>>,
        from: Bound<&[u8]>,
        to: Bound<&[u8]>,
        found_by: FoundBy,
    ) -> Self {
        let lower = lower_bound_key(runs[0].first_key(), from);
        Self {
            source: MergeSource::Level(LevelRunIter::new(
                runs,
                OwnedBound::from_ref(from),
                OwnedBound::from_ref(to),
                found_by,
            )),
            head: Head::Unopened(lower),
        }
    }

    fn advance(&mut self) -> Result<(), BackError> {
        match self.source.step() {
            Ok(Step::Entry((k, v))) => {
                self.head = Head::Loaded(k, v);
                Ok(())
            }
            Ok(Step::NextRun(lower)) => {
                self.head = Head::Unopened(lower);
                Ok(())
            }
            Ok(Step::Done) => {
                self.head = Head::Done;
                Ok(())
            }
            Err(e) => {
                self.head = Head::Done;
                Err(e)
            }
        }
    }

    fn take_loaded(&mut self) -> Option<OwnedEntry> {
        if matches!(self.head, Head::Loaded(_, _))
            && let Head::Loaded(k, v) = mem::replace(&mut self.head, Head::NeedAdvance)
        {
            Some((k, v))
        } else {
            None
        }
    }
}

/// Streaming merge iterator over sorted run sources ordered from newest to oldest.
pub(crate) struct MergeIter {
    sources: Vec<BufferedSource>,
    emit_deletes: bool,
    done: bool,
    cur_key: Vec<u8>,
    cur_val: Option<Vec<u8>>,
}

impl MergeIter {
    /// Builds a merge iterator over every run of `version` overlapping `(from, to)`.
    pub(crate) fn for_version(
        version: &super::version::RunVersion,
        from: Bound<&[u8]>,
        to: Bound<&[u8]>,
        found_by: FoundBy,
        emit_deletes: bool,
    ) -> Self {
        if is_empty_range(from, to) {
            return Self::empty(emit_deletes);
        }
        let mut sources = Vec::new();
        let levels = version.levels();
        // Level 0 runs overlap; newest has highest priority (lowest index).
        for run in levels[0].iter().rev() {
            if run.overlaps(from, to) {
                sources.push(BufferedSource::single(Arc::clone(run), from, to, found_by));
            }
        }
        // Lower levels hold strictly disjoint runs sorted by ascending key range.
        for level in &levels[1..] {
            if level.is_empty() {
                continue;
            }
            let start = match from {
                Bound::Unbounded => 0,
                Bound::Included(k) => level.partition_point(|r| r.last_key() < k),
                Bound::Excluded(k) => level.partition_point(|r| r.last_key() <= k),
            };
            let mut overlapping = Vec::new();
            for run in &level[start..] {
                let past_end = match to {
                    Bound::Unbounded => false,
                    Bound::Included(k) => run.first_key() > k,
                    Bound::Excluded(k) => run.first_key() >= k,
                };
                if past_end {
                    break;
                }
                overlapping.push(Arc::clone(run));
            }
            if !overlapping.is_empty() {
                sources.push(BufferedSource::level(overlapping, from, to, found_by));
            }
        }
        let done = sources.is_empty();
        Self {
            sources,
            emit_deletes,
            done,
            cur_key: Vec::new(),
            cur_val: None,
        }
    }

    /// Builds a full-range merge iterator over `l0_newest_first` (one source per
    /// run, newest first) followed by disjoint `l1_sorted` (ascending key order).
    pub(crate) fn from_l0_and_l1(
        l0_newest_first: Vec<Arc<LazyRun>>,
        l1_sorted: Vec<Arc<LazyRun>>,
        found_by: FoundBy,
        emit_deletes: bool,
    ) -> Self {
        let mut sources =
            Vec::with_capacity(l0_newest_first.len() + usize::from(!l1_sorted.is_empty()));
        for run in l0_newest_first {
            sources.push(BufferedSource::single(
                run,
                Bound::Unbounded,
                Bound::Unbounded,
                found_by,
            ));
        }
        if !l1_sorted.is_empty() {
            sources.push(BufferedSource::level(
                l1_sorted,
                Bound::Unbounded,
                Bound::Unbounded,
                found_by,
            ));
        }
        let done = sources.is_empty();
        Self {
            sources,
            emit_deletes,
            done,
            cur_key: Vec::new(),
            cur_val: None,
        }
    }

    fn empty(emit_deletes: bool) -> Self {
        Self {
            sources: Vec::new(),
            emit_deletes,
            done: true,
            cur_key: Vec::new(),
            cur_val: None,
        }
    }
}

impl ChangeIter for MergeIter {
    fn next(&mut self) -> Result<Option<Entry<'_>>, BackError> {
        loop {
            if self.done {
                return Ok(None);
            }
            for src in &mut self.sources {
                if matches!(src.head, Head::NeedAdvance)
                    && let Err(e) = src.advance()
                {
                    self.done = true;
                    return Err(e);
                }
            }
            // Select the minimum key across loaded entries and unopened lower
            // bounds. On an exact tie, prefer an unopened source so it is opened
            // before emitting a potentially older loaded entry.
            let mut best: Option<(usize, &[u8], bool)> = None;
            for (idx, src) in self.sources.iter().enumerate() {
                let (key, unopened) = match &src.head {
                    Head::Loaded(k, _) => (k.as_slice(), false),
                    Head::Unopened(fk) => (fk.as_slice(), true),
                    Head::Done | Head::NeedAdvance => continue,
                };
                let better = match best {
                    None => true,
                    Some((_, best_key, best_unopened)) => match key.cmp(best_key) {
                        Ordering::Less => true,
                        Ordering::Greater => false,
                        Ordering::Equal => unopened && !best_unopened,
                    },
                };
                if better {
                    best = Some((idx, key, unopened));
                }
            }
            let Some((winner, _, unopened)) = best else {
                self.done = true;
                return Ok(None);
            };
            if unopened {
                if let Err(e) = self.sources[winner].advance() {
                    self.done = true;
                    return Err(e);
                }
                continue;
            }
            let Some((key, val)) = self.sources[winner].take_loaded() else {
                self.done = true;
                return Ok(None);
            };
            // Mark every older loaded source carrying the same key as shadowed.
            // Every remaining Unopened source has lower bound strictly > key.
            for src in &mut self.sources[winner + 1..] {
                if let Head::Loaded(other_key, _) = &src.head
                    && other_key.as_slice() == key.as_slice()
                {
                    src.head = Head::NeedAdvance;
                }
            }
            if val.is_none() && !self.emit_deletes {
                continue;
            }
            self.cur_key = key;
            self.cur_val = val;
            return Ok(Some((self.cur_key.as_slice(), self.cur_val.as_deref())));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    use zr_core::Lsn;
    use zr_io::{Dir, DirLock, File, Pending, SimClock, SimDisk};

    use super::*;
    use crate::dview::run::{RunConfig, RunWriter, parse_run_name};

    struct CountOpens {
        inner: Arc<dyn Dir>,
        opens: Arc<AtomicUsize>,
    }

    impl Dir for CountOpens {
        fn list(&self) -> io::Result<Vec<String>> {
            self.inner.list()
        }
        fn exists(&self, name: &str) -> io::Result<bool> {
            self.inner.exists(name)
        }
        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            if parse_run_name(name).is_some() {
                self.opens.fetch_add(1, AtomicOrdering::Relaxed);
            }
            self.inner.open(name)
        }
        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            self.inner.create(name)
        }
        fn remove(&self, name: &str) -> io::Result<()> {
            self.inner.remove(name)
        }
        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.inner.rename(from, to)
        }
        fn sync(&self) -> io::Result<()> {
            self.inner.sync()
        }
        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            self.inner.subdir(name)
        }
        fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
            self.inner.open_subdir(name)
        }
        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
            self.inner.begin_prepare(name, len)
        }
        fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
            self.inner.lock(name)
        }
        fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
            self.inner.lock_anywhere(name)
        }
        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }
    }

    fn write_run(
        dir: &Arc<dyn Dir>,
        num: u64,
        level: u8,
        entries: &[(&[u8], &[u8])],
    ) -> Arc<LazyRun> {
        let cfg = RunConfig {
            unit_bytes: 4096,
            block_bytes: 4096,
            run_bytes: 32 << 10,
            filter_bits: 0,
            filter_key: [0u8; 16],
            write_buffer_bytes: 4096,
        };
        let mut w = RunWriter::create(Arc::clone(dir), num, Lsn(1), Lsn(1), cfg).expect("create");
        for &(k, v) in entries {
            w.push(k, Some(v)).expect("push");
        }
        let meta = w.finish().expect("finish");
        Arc::new(LazyRun::new(Arc::clone(dir), level, meta, 4096, [0u8; 16]))
    }

    #[test]
    fn level_run_iter_poisons_after_error() {
        let disk = SimDisk::new(1, SimClock::new(0));
        let dir = disk.dir("v");
        let r1 = write_run(&dir, 1, 1, &[(b"a", b"1")]);
        let r2 = write_run(&dir, 2, 1, &[(b"z", b"2")]);
        dir.remove("00000000000000000001.run").expect("remove");

        let mut it = LevelRunIter::new(
            vec![r1, r2],
            OwnedBound::Unbounded,
            OwnedBound::Unbounded,
            FoundBy::Scan,
        );
        assert!(matches!(it.step(), Err(BackError::Damage(_))));
        assert!(matches!(it.step(), Ok(Step::Done)));
    }

    #[test]
    fn merge_iter_defers_opening_next_disjoint_level_run() {
        let disk = SimDisk::new(2, SimClock::new(0));
        let opens = Arc::new(AtomicUsize::new(0));
        let dir: Arc<dyn Dir> = Arc::new(CountOpens {
            inner: disk.dir("v"),
            opens: Arc::clone(&opens),
        });
        let l1_first = write_run(&dir, 1, 1, &[(b"a", b"1")]);
        let l1_second = write_run(&dir, 2, 1, &[(b"m", b"2")]);
        let l0_mid = write_run(&dir, 3, 0, &[(b"c", b"3")]);

        let mut merge = MergeIter::from_l0_and_l1(
            vec![l0_mid],
            vec![l1_first, l1_second],
            FoundBy::Scan,
            false,
        );
        assert_eq!(opens.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(merge.next().expect("a"), Some((&b"a"[..], Some(&b"1"[..]))));
        assert_eq!(opens.load(AtomicOrdering::Relaxed), 1);
        // Advancing past l1_first must transition l1 to Unopened("m") without opening run 2.
        assert_eq!(merge.next().expect("c"), Some((&b"c"[..], Some(&b"3"[..]))));
        assert_eq!(opens.load(AtomicOrdering::Relaxed), 2);
        // Reaching "m" opens run 2.
        assert_eq!(merge.next().expect("m"), Some((&b"m"[..], Some(&b"2"[..]))));
        assert_eq!(opens.load(AtomicOrdering::Relaxed), 3);
        assert_eq!(merge.next().expect("end"), None);
    }
}
