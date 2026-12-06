//! Readers of a partition's tables, as steps of world W0.
//!
//! The standby's versions are published to the readers as the runtime's
//! follower publishes them, and their housekeeping runs at each step, on the
//! world's clock. At a step where the oracle's reference stands at the
//! newest position published, a view is taken and read: records and
//! counters by key, and at the world's checks every table scanned in pages
//! both ways, with its splits and its estimate. Every row must equal the
//! reference's at the view's position. A few views are kept across steps
//! and read again: each must read what it read first, or be told it
//! expired. A wait is a step too: it looks once, as a reader whose time is
//! up would, and is told `Behind` past the newest position.

use std::ops::Bound;
use std::sync::Arc;
use std::time::Duration;

use zr_base::Rng;
use zr_core::{KeyRange, Lsn, Nanos, StateVersion, TableId, TableKind, TableSpec};
use zr_io::{Clock, SimClock};
use zr_state::{Behind, Page, ReadError, Reader, ReaderSettings, Readers, TablesVersion, View};
use zr_testkit::state::MapStore;

use crate::history::Rule;

/// Views kept across steps, at most.
const KEPT: usize = 4;
/// Keys read in each table at each look, when it holds more.
const SAMPLE: usize = 8;
/// Records a page of a scan holds, few so that a scan takes many pages.
const PAGE: usize = 5;
/// The parts a table is split into at a check.
const PARTS: usize = 3;
/// A key no table of the world holds.
const ABSENT: &[u8] = b"\xffabsent";

/// What the readers' steps did, so that a test can see they did enough.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReaderSteps {
    /// Versions published to the readers.
    pub published: u64,
    /// Views taken at the reference's position and read.
    pub views: u64,
    /// Rows read through a view, each equal to the reference's.
    pub compared: u64,
    /// Tables scanned to their end through a view, one way or the other.
    pub scans: u64,
    /// Rows read again through a view kept from an earlier step.
    pub reread: u64,
    /// Kept views told they expired, past their time or closed.
    pub expired: u64,
    /// Waits past the newest position, told `Behind`.
    pub behind: u64,
    /// What was found wrong.
    pub found: u64,
}

/// A record read through a view: its table, its key, and its value if the
/// view held it.
type Row = (TableId, Vec<u8>, Option<Vec<u8>>);

/// A view kept across steps, and the records it read when it was taken.
struct Kept {
    view: View,
    rows: Vec<Row>,
}

/// The readers of the world's partition and what their steps hold.
pub(crate) struct ReaderStepsOf {
    clock: SimClock,
    kinds: Arc<[(TableId, TableKind)]>,
    readers: Readers,
    reader: Reader,
    /// The position of the newest version published to them.
    published: Lsn,
    kept: Vec<Kept>,
    rng: Rng,
    page: Page,
    out: Vec<u8>,
    stats: ReaderSteps,
    /// What was found and not yet handed to the world's history.
    found: Vec<String>,
}

/// Holds short enough that views kept across steps expire within a run.
fn settings() -> ReaderSettings {
    let mut settings = ReaderSettings::default();
    settings.view_hold = Duration::from_millis(4);
    settings.scan_hold = Duration::from_millis(8);
    settings.export_hold = Duration::from_millis(16);
    settings.view_check = Duration::from_millis(1);
    settings.slots = 16;
    settings
}

impl ReaderStepsOf {
    pub(crate) fn new(tables: &[TableSpec], clock: SimClock, seed: u64) -> ReaderStepsOf {
        let readers = Readers::new(settings(), Arc::new(clock.clone()));
        let reader = readers.reader();
        ReaderStepsOf {
            clock,
            kinds: TablesVersion::kinds(tables),
            readers,
            reader,
            published: Lsn::ZERO,
            kept: Vec::new(),
            rng: Rng::new(seed ^ 0x7265_6164_6572_7300),
            page: Page::new(PAGE, 1 << 10),
            out: Vec::new(),
            stats: ReaderSteps::default(),
            found: Vec::new(),
        }
    }

    pub(crate) fn stats(&self) -> ReaderSteps {
        self.stats
    }

    pub(crate) fn take_found(&mut self) -> Vec<(Rule, String)> {
        self.found
            .drain(..)
            .map(|detail| (Rule::Diverged, format!("the readers: {detail}")))
            .collect()
    }

    fn find(&mut self, detail: String) {
        self.stats.found += 1;
        self.found.push(detail);
    }

    /// Publishes the standby's newest version, if it is newer than the last,
    /// then runs the readers' housekeeping.
    pub(crate) fn follow(&mut self, version: Option<Arc<dyn StateVersion>>) {
        let now: Nanos = self.clock.now();
        if let Some(version) = version
            && version.position() > self.published
        {
            let position = version.position();
            let read = Arc::new(TablesVersion::new(version, self.kinds.clone()));
            match self.readers.publish(read, now) {
                Ok(()) => {
                    self.published = position;
                    self.stats.published += 1;
                }
                Err(_) => self.find(format!(
                    "the version at {position} was refused with no reader copying one"
                )),
            }
        }
        self.readers.housekeep(now);
    }

    /// The partition went down: every view is told the store closed, and
    /// the readers start again from the next standby's versions.
    pub(crate) fn reset(&mut self) {
        self.readers.close();
        for kept in std::mem::take(&mut self.kept) {
            let Some((table, key, _)) = kept.rows.first() else {
                continue;
            };
            // Closed, or past its time before that.
            match kept.view.get(*table, key, &mut self.out) {
                Err(ReadError::Expired(_)) => {
                    self.stats.expired += 1;
                }
                other => self.find(format!(
                    "a view at {} read {other:?} after its store closed",
                    kept.view.position()
                )),
            }
        }
        self.readers = Readers::new(settings(), Arc::new(self.clock.clone()));
        self.reader = self.readers.reader();
        self.published = Lsn::ZERO;
    }

    /// Reads the views kept from earlier steps again, then, if the
    /// reference stands at the newest position published, takes a view and
    /// compares what it reads with the reference: a sample of keys, and
    /// when `deep`, every table scanned both ways, split and estimated.
    pub(crate) fn look(&mut self, (at, reference): (Lsn, &MapStore), deep: bool) {
        self.reread();
        if at == Lsn::ZERO || self.reader.newest() != at {
            return;
        }
        let view = match self.reader.view() {
            Ok(view) => view,
            Err(e) => {
                self.find(format!("no view of the newest version, at {at}: {e}"));
                return;
            }
        };
        if view.position() != at {
            self.find(format!(
                "a view of the newest version, at {at}, reads {}",
                view.position()
            ));
            return;
        }
        self.stats.views += 1;
        let mut rows = Vec::new();
        for spec in reference.specs() {
            match spec.kind {
                TableKind::Records => {
                    self.records(&view, reference, spec.id, &mut rows);
                    if deep {
                        self.scan(&view, reference, spec.id, false);
                        self.scan(&view, reference, spec.id, true);
                        self.split(&view, reference, spec.id);
                    }
                }
                TableKind::Counters { lanes } => {
                    self.counters(&view, reference, spec.id, usize::from(lanes));
                }
                _ => {}
            }
        }
        self.wait(at);
        if self.kept.len() < KEPT {
            self.kept.push(Kept { view, rows });
        } else {
            let at = self.rng.below(KEPT as u64) as usize;
            self.kept[at] = Kept { view, rows };
        }
    }

    /// Up to [`SAMPLE`] of `keys`, and a key no table holds.
    fn sample<'a>(&mut self, keys: impl Iterator<Item = &'a [u8]>) -> Vec<Vec<u8>> {
        let all: Vec<&[u8]> = keys.collect();
        let mut picked: Vec<Vec<u8>> = if all.len() <= SAMPLE {
            all.iter().map(|key| key.to_vec()).collect()
        } else {
            (0..SAMPLE)
                .map(|_| all[self.rng.below(all.len() as u64) as usize].to_vec())
                .collect()
        };
        picked.push(ABSENT.to_vec());
        picked
    }

    fn records(&mut self, view: &View, reference: &MapStore, table: TableId, rows: &mut Vec<Row>) {
        let at = view.position();
        for key in self.sample(reference.records(table).map(|(key, _)| key)) {
            let held = match view.get(table, &key, &mut self.out) {
                Ok(found) => found.then(|| self.out.clone()),
                Err(e) => {
                    self.find(format!("a get of {key:?} in table {table} at {at}: {e}"));
                    continue;
                }
            };
            let want = reference.value(table, &key);
            if held.as_deref() != want {
                self.find(format!(
                    "a view at {at} reads {held:?} under {key:?} of table {table}, and the reference {want:?}"
                ));
            } else {
                self.stats.compared += 1;
            }
            rows.push((table, key, held));
        }
    }

    fn counters(&mut self, view: &View, reference: &MapStore, table: TableId, lanes: usize) {
        let at = view.position();
        for key in self.sample(reference.counters(table).map(|(key, _)| key)) {
            let mut held = [0i128; 4];
            let held = &mut held[..lanes.min(4)];
            let exists = match view.count(table, &key, held) {
                Ok(exists) => exists,
                Err(e) => {
                    self.find(format!("a count of {key:?} in table {table} at {at}: {e}"));
                    continue;
                }
            };
            let want = reference.counter(table, &key);
            if exists != want.is_some() || want.is_some_and(|want| want != &held[..]) {
                self.find(format!(
                    "a view at {at} counts {held:?} (present: {exists}) under {key:?} of table {table}, and the reference {want:?}"
                ));
            } else {
                self.stats.compared += 1;
            }
        }
    }

    /// Scans `table` to its end in pages, in key order or in reverse, and
    /// compares every record with the reference's.
    fn scan(&mut self, view: &View, reference: &MapStore, table: TableId, reverse: bool) {
        let at = view.position();
        let mut want: Vec<(&[u8], &[u8])> = reference.records(table).collect();
        if reverse {
            want.reverse();
        }
        let range = if reverse {
            KeyRange::all().rev()
        } else {
            KeyRange::all()
        };
        let mut read: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut after: Option<Vec<u8>> = None;
        loop {
            match view.scan(table, range, after.as_deref(), &mut self.page) {
                Ok(done) => {
                    read.extend(
                        self.page
                            .iter()
                            .map(|(key, value)| (key.to_vec(), value.to_vec())),
                    );
                    if done {
                        break;
                    }
                    if read.len() > want.len() {
                        // A stream that does not move on would never end.
                        break;
                    }
                    match self.page.last_key() {
                        Some(last) => after = Some(last.to_vec()),
                        None => {
                            self.find(format!(
                                "a scan of table {table} at {at} gave an empty page short of its end"
                            ));
                            return;
                        }
                    }
                }
                // Past its time between two pages: nothing whole to compare.
                Err(ReadError::Expired(_)) => return,
                Err(e) => {
                    self.find(format!("a scan of table {table} at {at}: {e}"));
                    return;
                }
            }
        }
        let same = read.len() == want.len()
            && read
                .iter()
                .zip(&want)
                .all(|((key, value), (k, v))| key == k && value == v);
        if same {
            self.stats.scans += 1;
            self.stats.compared += read.len() as u64;
        } else {
            self.find(format!(
                "a scan of table {table} at {at} (reverse: {reverse}) read {} records, and the reference holds {}",
                read.len(),
                want.len()
            ));
        }
    }

    /// The splits of `table` cut it into runs that cover it once, and its
    /// estimate is within a factor of 2 of the reference's.
    fn split(&mut self, view: &View, reference: &MapStore, table: TableId) {
        let at = view.position();
        let keys: Vec<&[u8]> = reference.records(table).map(|(key, _)| key).collect();
        let bytes: u64 = reference
            .records(table)
            .map(|(key, value)| (key.len() + value.len()) as u64)
            .sum();
        let mut splits = Vec::new();
        match view.splits(table, KeyRange::all(), PARTS, &mut splits) {
            Ok(()) => {
                let ordered = splits.windows(2).all(|pair| pair[0] < pair[1]);
                let inside = splits
                    .iter()
                    .all(|split| keys.first().is_some_and(|first| split.as_slice() > *first));
                let held = splits
                    .iter()
                    .all(|split| keys.binary_search(&split.as_slice()).is_ok());
                if splits.len() >= PARTS || !ordered || !inside || !held {
                    self.find(format!(
                        "the splits of table {table} at {at} are {splits:?}, of {} keys",
                        keys.len()
                    ));
                }
            }
            Err(e) => self.find(format!("the splits of table {table} at {at}: {e}")),
        }
        let range = KeyRange::new(Bound::Unbounded, Bound::Unbounded);
        match view.estimate(table, range) {
            Ok(estimate) => {
                let rows = keys.len() as u64;
                let within = |got: u64, want: u64| got <= want * 2 && want <= got * 2;
                if !within(estimate.rows, rows) || !within(estimate.bytes, bytes) {
                    self.find(format!(
                        "the estimate of table {table} at {at} is {estimate:?}, of {rows} records and {bytes} bytes"
                    ));
                }
            }
            Err(e) => self.find(format!("the estimate of table {table} at {at}: {e}")),
        }
    }

    /// A wait at the newest position is met at once, and one past it is
    /// told `Behind` with the newest position, its time being up.
    fn wait(&mut self, at: Lsn) {
        match self.reader.wait(at, Duration::ZERO) {
            Ok(view) if view.position() >= at => {}
            other => self.find(format!(
                "a wait for {at}, the newest position, gave {other:?}"
            )),
        }
        let past = Lsn(at.0 + 1);
        match self.reader.wait(past, Duration::ZERO) {
            Err(ReadError::Behind(Behind { reached })) if reached == at => {
                self.stats.behind += 1;
            }
            other => self.find(format!(
                "a wait for {past}, past the newest position {at}, gave {other:?}"
            )),
        }
    }

    /// Reads each kept view's records again: it reads what it read first,
    /// or is told it expired, and is then let go.
    fn reread(&mut self) {
        let mut kept = std::mem::take(&mut self.kept);
        kept.retain(|kept| {
            let at = kept.view.position();
            for (table, key, first) in &kept.rows {
                match kept.view.get(*table, key, &mut self.out) {
                    Ok(found) => {
                        let now = found.then_some(self.out.as_slice());
                        if now != first.as_deref() {
                            let now = now.map(<[u8]>::to_vec);
                            self.find(format!(
                                "a view at {at} read {first:?} under {key:?} of table {table}, and later {now:?}"
                            ));
                            return false;
                        }
                        self.stats.reread += 1;
                    }
                    Err(ReadError::Expired(_)) => {
                        self.stats.expired += 1;
                        return false;
                    }
                    Err(e) => {
                        self.find(format!("a view at {at} kept from an earlier step: {e}"));
                        return false;
                    }
                }
            }
            true
        });
        self.kept = kept;
    }
}
