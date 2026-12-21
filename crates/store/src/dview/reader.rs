//! What the store shows to whoever reads it, and how it is read.
//!
//! A key is looked for in the table that takes commits, then in the frozen
//! table, then in the store behind them: the first that says anything of
//! the key is right, a delete mark included. A scan merges the three in
//! key order under the same rule.
//!
//! Every read asks first whether the view is known to be damaged, and is
//! then refused by the damage's name. A read that finds damage records it
//! before it returns its error.

use std::cmp::Ordering;
use std::iter::Peekable;
use std::mem;
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};

use zr_core::{Lsn, StoreError, ViewReader};
use zr_io::DirLock;

use super::back::{BackError, BackVersion, ChangeIter, Entry, JournalMark};
use super::mark::Health;
use super::table::{Account, Change, Table, entry_size};

/// What the store holds at one moment. It changes only under the write
/// lock, and only by the store's own thread.
pub(crate) struct State {
    /// The table that takes commits.
    pub active: Table,
    /// The table handed to the store behind, until that store holds it.
    pub frozen: Option<Arc<Table>>,
    /// The store behind, as it was when it last took a table.
    pub version: Arc<dyn BackVersion>,
    /// The position of the last commit.
    pub checkpoint: Lsn,
    /// Highest synced journal record sequence applied to `active`/`frozen`/`version`.
    pub journal_seq: u64,
    /// Journal mark covered durably by `version`.
    pub back_mark: JournalMark,
}

impl State {
    /// The state of a store opened over a view that is marked as damaged,
    /// or found damaged while it was opened: nothing of the view is held,
    /// and `checkpoint` is the last that is known of it.
    pub(crate) fn unread(checkpoint: Lsn) -> State {
        State {
            active: Table::default(),
            frozen: None,
            version: Arc::new(Unread),
            checkpoint,
            journal_seq: 0,
            back_mark: JournalMark { epoch: 1, seq: 0 },
        }
    }
}

/// Stands where the store behind would in a store that reads nothing of
/// its view. Every call of such a store is refused before it comes here,
/// and this refuses as well.
struct Unread;

impl Unread {
    fn refusal() -> BackError {
        BackError::Store(StoreError::Corrupt(
            "the view is marked as damaged and nothing of it is read".into(),
        ))
    }
}

impl BackVersion for Unread {
    fn position(&self) -> Lsn {
        Lsn(0)
    }

    fn get(&self, _key: &[u8]) -> Result<Option<Change>, BackError> {
        Err(Unread::refusal())
    }

    fn range(&self, _from: Bound<&[u8]>, _to: Bound<&[u8]>) -> Box<dyn ChangeIter + '_> {
        Box::new(Unread)
    }

    fn parts(&self) -> usize {
        0
    }

    fn check(&self, _part: usize) -> Result<(), BackError> {
        Err(Unread::refusal())
    }
}

impl ChangeIter for Unread {
    fn next(&mut self) -> Result<Option<Entry<'_>>, BackError> {
        Err(Unread::refusal())
    }
}

/// The part of a store its readers share with it.
pub(crate) struct Shared {
    state: RwLock<State>,
    /// The bytes the tables hold.
    pub account: Arc<Account>,
    /// What is known of damage to the view.
    pub health: Health,
    scan_page_bytes: usize,
    /// Checkpoint position `P` of the newest complete hard-linked backup, if any.
    pin: Mutex<Option<Lsn>>,
    /// Durable count of damage marks cleared via offline full check, read at open.
    marks_cleared: u64,
    /// Odd while a journal segment release is publishing `back_mark` and
    /// unlinking released `.jseg` files; incremented again when complete.
    journal_release_gen: AtomicU64,
}

pub(crate) struct JournalReleaseGuard<'a>(&'a Shared);

impl Drop for JournalReleaseGuard<'_> {
    fn drop(&mut self) {
        self.0
            .journal_release_gen
            .fetch_add(1, AtomicOrdering::Release);
    }
}

/// What a scan is after.
struct Query<'a> {
    prefix: &'a [u8],
    /// The first key past every key with the prefix, if there is one.
    end: Option<Vec<u8>>,
    /// The size a page is gathered up to.
    limit: u64,
}

/// The first key that sorts after every key that starts with `prefix`:
/// the prefix with its last byte that is not 255 made one larger and what
/// follows it cut off. `None` if every byte is 255, or there is no byte.
fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let last = prefix.iter().rposition(|byte| *byte != u8::MAX)?;
    let mut end = prefix[..=last].to_vec();
    end[last] += 1;
    Some(end)
}

/// Keys and what is held for each, in key order, in one buffer.
#[derive(Default)]
struct Gathered {
    bytes: Vec<u8>,
    /// The length of each key and of its value; no value is a delete mark.
    lens: Vec<(usize, Option<usize>)>,
    /// Where the last key begins in `bytes`.
    last: usize,
    /// The sum of the sizes of the entries.
    size: u64,
}

impl Gathered {
    fn clear(&mut self) {
        self.bytes.clear();
        self.lens.clear();
        self.last = 0;
        self.size = 0;
    }

    fn push(&mut self, key: &[u8], value: Option<&[u8]>) {
        self.last = self.bytes.len();
        self.bytes.extend_from_slice(key);
        self.bytes.extend_from_slice(value.unwrap_or_default());
        self.lens.push((key.len(), value.map(<[u8]>::len)));
        self.size += entry_size(key.len(), value.map_or(0, <[u8]>::len));
    }

    /// Whether it holds as much as a page may: at least one entry, and
    /// `limit` bytes or more.
    fn full(&self, limit: u64) -> bool {
        !self.lens.is_empty() && self.size >= limit
    }

    fn last_key(&self) -> Option<&[u8]> {
        let (key, _) = self.lens.last()?;
        Some(&self.bytes[self.last..self.last + key])
    }

    fn iter(&self) -> impl Iterator<Item = Entry<'_>> {
        let mut rest = &self.bytes[..];
        self.lens.iter().map(move |&(key, value)| {
            let (key, after) = rest.split_at(key);
            let (held, after) = after.split_at(value.unwrap_or(0));
            rest = after;
            (key, value.map(|_| held))
        })
    }

    /// Calls `visit` with each key and value. Returns false once `visit`
    /// does.
    fn visit(&self, visit: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> bool {
        for (key, value) in self.iter() {
            if let Some(value) = value
                && !visit(key, value)
            {
                return false;
            }
        }
        true
    }
}

/// The changes of the two tables in memory in key order, the newer table's
/// change winning where both have one for a key.
struct Tables<N: Iterator, O: Iterator> {
    newer: Peekable<N>,
    older: Peekable<O>,
}

impl<'a, N, O> Iterator for Tables<N, O>
where
    N: Iterator<Item = Entry<'a>>,
    O: Iterator<Item = Entry<'a>>,
{
    type Item = Entry<'a>;

    fn next(&mut self) -> Option<Entry<'a>> {
        let order = match (self.newer.peek(), self.older.peek()) {
            (None, None) => return None,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some((newer, _)), Some((older, _))) => newer.cmp(older),
        };
        match order {
            Ordering::Less => self.newer.next(),
            Ordering::Greater => self.older.next(),
            Ordering::Equal => {
                self.older.next();
                self.newer.next()
            }
        }
    }
}

/// What one page of a scan is gathered from, beside the changes copied out
/// of the table that takes commits: the frozen table and the store behind
/// as they were at that moment.
struct Stretch {
    /// Whether the table that takes commits held more with the prefix
    /// than was copied: the page then ends at the last key copied.
    cut: bool,
    frozen: Option<Arc<Table>>,
    version: Arc<dyn BackVersion>,
}

impl Stretch {
    /// Merges `copied`, the frozen table and the store behind from `from`
    /// on into `page`, until the page is full or the stretch ends. Returns
    /// whether there is more to scan, and leaves in `next` the key to go
    /// on after.
    fn gather(
        &self,
        query: &Query<'_>,
        from: Bound<&[u8]>,
        copied: &Gathered,
        page: &mut Gathered,
        next: &mut Vec<u8>,
    ) -> Result<bool, BackError> {
        // The tables behind are read as far as the changes copied reach.
        let bound = if self.cut { copied.last_key() } else { None };
        let to = match (bound, &query.end) {
            (Some(key), _) => Bound::Included(key),
            (None, Some(end)) => Bound::Excluded(&end[..]),
            (None, None) => Bound::Unbounded,
        };
        let within =
            |key: &[u8]| key.starts_with(query.prefix) && bound.is_none_or(|bound| key <= bound);
        let frozen = self.frozen.as_deref().into_iter();
        let older = frozen
            .flat_map(|table| table.range(from))
            .map(|(key, change)| (key, change.value()))
            .take_while(|(key, _)| within(key));
        let mut tables = Tables {
            newer: copied.iter().peekable(),
            older: older.peekable(),
        }
        .peekable();
        let mut behind = self.version.range(from, to);
        let mut back = behind.next()?;
        loop {
            let order = match (tables.peek(), back) {
                (None, None) => break,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some((ours, _)), Some((theirs, _))) => (*ours).cmp(theirs),
            };
            if page.full(query.limit) {
                return Ok(true);
            }
            // A table in memory is newer than the store behind.
            let entry = match order {
                Ordering::Greater => back,
                _ => tables.next(),
            };
            let Some((key, value)) = entry else { break };
            next.clear();
            next.extend_from_slice(key);
            if let Some(value) = value {
                page.push(key, Some(value));
            }
            if order != Ordering::Less {
                back = behind.next()?;
            }
        }
        match bound {
            Some(bound) => {
                next.clear();
                next.extend_from_slice(bound);
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

impl Shared {
    /// The shared part of a store that holds `state`.
    pub(crate) fn new(
        state: State,
        account: Arc<Account>,
        health: Health,
        scan_page_bytes: usize,
        pin: Option<Lsn>,
        marks_cleared: u64,
    ) -> Shared {
        Shared {
            state: RwLock::new(state),
            account,
            health,
            scan_page_bytes,
            pin: Mutex::new(pin),
            marks_cleared,
            journal_release_gen: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(crate) fn begin_journal_release(&self) -> JournalReleaseGuard<'_> {
        self.journal_release_gen
            .fetch_add(1, AtomicOrdering::AcqRel);
        JournalReleaseGuard(self)
    }

    #[inline]
    pub(crate) fn journal_release_gen(&self) -> u64 {
        self.journal_release_gen.load(AtomicOrdering::Acquire)
    }

    /// Checkpoint position `P` of the newest complete backup, if any.
    pub(crate) fn pin(&self) -> Option<Lsn> {
        *self
            .pin
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Updates the cached backup pin after a newer hard-linked backup commits.
    pub(crate) fn set_pin(&self, pin: Option<Lsn>) {
        *self
            .pin
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = pin;
    }

    /// Durable count of damage marks cleared via full offline check, read at open.
    #[inline]
    pub(crate) fn marks_cleared(&self) -> u64 {
        self.marks_cleared
    }

    /// The error a caller is given for what the store behind reported.
    /// Damage is recorded before this returns, on the caller's thread and
    /// under no lock of the tables.
    pub(crate) fn tell(&self, e: BackError) -> StoreError {
        match e {
            BackError::Store(e) => e,
            BackError::Damage(damage) => self.health.record(damage, self.checkpoint()),
        }
    }

    /// The state, to read. A lock poisoned by a visitor that panicked is
    /// taken all the same: the state changes only under the write lock,
    /// which no visitor runs under.
    pub(crate) fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The state, to change.
    pub(crate) fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The position of the last commit.
    pub(crate) fn checkpoint(&self) -> Lsn {
        self.read().checkpoint
    }

    /// The value of `key`, if it has one.
    pub(crate) fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.health.refuse()?;
        self.lookup(key).map_err(|e| self.tell(e))
    }

    /// Looks `key` up in the table that takes commits, then in the one
    /// handed on, then in the store behind.
    fn lookup(&self, key: &[u8]) -> Result<Option<Vec<u8>>, BackError> {
        let (frozen, version) = {
            let state = self.read();
            if let Some(change) = state.active.get(key) {
                return Ok(change.value().map(<[u8]>::to_vec));
            }
            (state.frozen.clone(), Arc::clone(&state.version))
        };
        if let Some(change) = frozen.as_deref().and_then(|table| table.get(key)) {
            return Ok(change.value().map(<[u8]>::to_vec));
        }
        Ok(version.get(key)?.and_then(Change::into_value))
    }

    /// Copies out of the table that takes commits its changes from `from`
    /// on with the prefix, a page's worth, and takes the tables behind it
    /// as they are at that moment.
    fn stretch(&self, query: &Query<'_>, from: Bound<&[u8]>, copied: &mut Gathered) -> Stretch {
        copied.clear();
        let state = self.read();
        let mut cut = false;
        for (key, change) in state.active.range(from) {
            if !key.starts_with(query.prefix) {
                break;
            }
            if copied.full(query.limit) {
                cut = true;
                break;
            }
            copied.push(key, change.value());
        }
        Stretch {
            cut,
            frozen: state.frozen.clone(),
            version: Arc::clone(&state.version),
        }
    }

    /// Calls `visit` with every key that starts with `prefix` and its
    /// value, in key order, until `visit` returns false.
    ///
    /// The entries are gathered a page at a time; `visit` is never called
    /// under the store's lock. Each page shows the store as it was when
    /// the page was gathered. While `visit` runs the scan holds nothing of
    /// the store's: neither the table handed on nor the store behind as it
    /// was, so a visitor that takes its time keeps no memory from being
    /// freed.
    pub(crate) fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        self.pages(prefix, visit).map_err(|e| self.tell(e))
    }

    fn pages(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), BackError> {
        let query = Query {
            prefix,
            end: prefix_end(prefix),
            limit: self.scan_page_bytes as u64,
        };
        let mut copied = Gathered::default();
        let mut page = Gathered::default();
        // The key the next page begins after, once there has been a page.
        let mut after: Option<Vec<u8>> = None;
        let mut next = Vec::new();
        loop {
            // Asked before every page: a scan does not go on over a view
            // another thread has found damaged.
            self.health.refuse()?;
            let from = match &after {
                Some(key) => Bound::Excluded(&key[..]),
                None => Bound::Included(prefix),
            };
            let stretch = self.stretch(&query, from, &mut copied);
            page.clear();
            let more = stretch.gather(&query, from, &copied, &mut page, &mut next)?;
            // The page is gathered: what it was gathered from is let go of
            // before the visitor is called.
            drop(stretch);
            if !page.visit(visit) || !more {
                return Ok(());
            }
            let before = after.replace(mem::take(&mut next));
            next = before.unwrap_or_default();
        }
    }
}

/// Reads a store from other threads.
pub(crate) struct Reader {
    pub shared: Arc<Shared>,
    /// Keeps the view directory lock held while a reader outlives the store
    /// (readers may still record `DAMAGE` on disk).
    pub _lock: Arc<Option<DirLock>>,
}

impl ViewReader for Reader {
    fn checkpoint(&self) -> Lsn {
        self.shared.checkpoint()
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.shared.get(key)
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        self.shared.scan(prefix, visit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_of_a_prefix_is_the_first_key_past_every_key_with_it() {
        assert_eq!(prefix_end(b""), None);
        assert_eq!(prefix_end(b"a"), Some(b"b".to_vec()));
        assert_eq!(prefix_end(b"ab\xff\xff"), Some(b"ac".to_vec()));
        assert_eq!(prefix_end(b"\xff\xff"), None);
    }
}
