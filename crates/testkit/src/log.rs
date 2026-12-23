//! An in-memory log, and the conformance suite for the log interface.
//!
//! [`MemLog`] keeps its records in memory and is durable only in the sense
//! that it outlives a handle: every clone and every [`MemLog::reopen`] is a
//! handle on the same records. It can hold an append in flight for as long
//! as a test likes and can fail one on demand, which is what makes it useful
//! for testing code that sits on a log.
//!
//! [`check_log`] takes a function that opens the log under test and panics
//! with a message naming the rule that was broken. Its rules need no crash,
//! so they cannot tell a log that syncs what it reports from one that does
//! not. [`check_log_on_disk`] can: it opens the log under test on a
//! simulated disk of its own, cuts the power and lets the process die at
//! the moments that matter, and checks what the log holds when it is opened
//! again.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};

use zr_base::Rng;
use zr_core::record::put_group_record;
use zr_core::{Log, LogError, LogReader, Lsn, Nanos, Records, Timestamp};
use zr_io::{Dir, Faults, SimClock, SimDisk, SimStats};

struct Inner {
    records: VecDeque<Vec<u8>>,
    /// The position of `records[0]`.
    first: u64,
    /// The last durable position.
    last: u64,
    max_batch: usize,
    hold: bool,
    fail_next: u32,
    appends: u64,
    shares_full_flushes: bool,
}

/// A log held in memory.
#[derive(Clone)]
pub struct MemLog {
    inner: Arc<Mutex<Inner>>,
    /// The batch in flight on this handle.
    flying: Option<Vec<Vec<u8>>>,
    stopped: bool,
}

impl Default for MemLog {
    fn default() -> MemLog {
        MemLog::new()
    }
}

impl MemLog {
    /// An empty log that takes batches of any size.
    pub fn new() -> MemLog {
        MemLog::with_max_batch(1 << 30)
    }

    /// An empty log that turns down batches over `max_batch` framed bytes.
    pub fn with_max_batch(max_batch: usize) -> MemLog {
        MemLog {
            inner: Arc::new(Mutex::new(Inner {
                records: VecDeque::new(),
                first: 1,
                last: 0,
                max_batch,
                hold: false,
                fail_next: 0,
                appends: 0,
                shares_full_flushes: false,
            })),
            flying: None,
            stopped: false,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A new handle on the same records, as a restart would get: whatever
    /// was in flight on the old handle is gone, and the log is not stopped.
    pub fn reopen(&self) -> MemLog {
        MemLog {
            inner: self.inner.clone(),
            flying: None,
            stopped: false,
        }
    }

    /// While on, appends stay in flight: `poll_append` answers `None`.
    pub fn hold(&self, on: bool) {
        self.lock().hold = on;
    }

    /// While on, the log says that its appends wait for a full flush of a
    /// device shared with other logs ([`Log::shares_full_flushes`]), for
    /// every handle. An engine asks when it opens on the log. Off by default.
    pub fn share_full_flushes(&self, on: bool) {
        self.lock().shares_full_flushes = on;
    }

    /// Makes the next `n` appends fail, each stopping the handle it was
    /// made on.
    pub fn fail_next_appends(&self, n: u32) {
        self.lock().fail_next = n;
    }

    /// The number of batches made durable.
    pub fn appends(&self) -> u64 {
        self.lock().appends
    }

    /// The payloads of the records held, in order.
    pub fn payloads(&self) -> Vec<Vec<u8>> {
        self.lock().records.iter().cloned().collect()
    }
}

#[allow(clippy::type_complexity, reason = "the visitor of LogReader::read")]
fn visit_from(
    inner: &Inner,
    from: Lsn,
    max: usize,
    visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
) -> Result<Lsn, LogError> {
    if from.0 > inner.last + 1 {
        return Ok(from);
    }
    if from.0 < inner.first {
        return Err(LogError::OutOfRange(from));
    }
    let mut at = from.0;
    let mut seen = 0;
    while at <= inner.last && seen < max {
        visit(Lsn(at), &inner.records[(at - inner.first) as usize])?;
        at += 1;
        seen += 1;
    }
    Ok(Lsn(at))
}

fn release(inner: &mut Inner, lsn: Lsn) {
    while inner.first < lsn.0 && inner.first <= inner.last {
        inner.records.pop_front();
        inner.first += 1;
    }
}

impl Log for MemLog {
    fn last(&self) -> Lsn {
        Lsn(self.lock().last)
    }

    fn first(&self) -> Lsn {
        Lsn(self.lock().first)
    }

    fn max_batch(&self) -> usize {
        self.lock().max_batch
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        if self.stopped {
            return Err(LogError::Stopped);
        }
        if self.flying.is_some() {
            return Err(LogError::Busy);
        }
        if records.framed_len() > self.max_batch() {
            return Err(LogError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "batch is larger than the log takes",
            )));
        }
        self.flying = Some(records.iter().map(<[u8]>::to_vec).collect());
        Ok(())
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        self.flying.as_ref()?;
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.hold {
            return None;
        }
        let batch = self.flying.take()?;
        if inner.fail_next > 0 && !batch.is_empty() {
            inner.fail_next -= 1;
            self.stopped = true;
            return Some(Err(LogError::Io(io::Error::other("injected failure"))));
        }
        if !batch.is_empty() {
            inner.appends += 1;
        }
        for payload in batch {
            inner.records.push_back(payload);
            inner.last += 1;
        }
        Some(Ok(Lsn(inner.last)))
    }

    fn shares_full_flushes(&self) -> bool {
        self.lock().shares_full_flushes
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        let inner = self.lock();
        if from.0 > inner.last + 1 {
            return Err(LogError::OutOfRange(from));
        }
        visit_from(&inner, from, usize::MAX, visit).map(|_| ())
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        release(&mut self.lock(), lsn);
        Ok(())
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Ok(Box::new(MemReader {
            inner: self.inner.clone(),
        }))
    }

    fn reader_factory(&self) -> Option<zr_core::LogReaderFactory> {
        let inner = self.inner.clone();
        Some(Arc::new(move || {
            Ok(Box::new(MemReader {
                inner: inner.clone(),
            }))
        }))
    }
}

struct MemReader {
    inner: Arc<Mutex<Inner>>,
}

impl MemReader {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl LogReader for MemReader {
    fn last(&self) -> Lsn {
        Lsn(self.lock().last)
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        visit_from(&self.lock(), from, max, visit)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        release(&mut self.lock(), lsn);
        Ok(())
    }

    fn first(&self) -> Option<Lsn> {
        let inner = self.lock();
        Some(if inner.records.is_empty() {
            Lsn(inner.last + 1)
        } else {
            Lsn(inner.first)
        })
    }

    fn held_bytes(&self, from: Lsn) -> Option<u64> {
        let inner = self.lock();
        if from.0 > inner.last || inner.records.is_empty() {
            return Some(0);
        }
        let skip = from.0.saturating_sub(inner.first) as usize;
        let bytes = inner
            .records
            .iter()
            .skip(skip)
            .map(|rec| rec.len() as u64)
            .fold(0u64, u64::saturating_add);
        Some(bytes)
    }
}

// ---- the conformance suite

/// A record payload that depends only on `i`, with a length that varies.
fn payload(i: u64) -> Vec<u8> {
    let len = (i * 37 % 200) as usize;
    (0..len).map(|j| (i as usize * 31 + j) as u8).collect()
}

fn batch(from: u64, count: u64) -> Records {
    let mut records = Records::new();
    for i in from..from + count {
        records.push(&payload(i));
    }
    records
}

/// Everything the suite has appended, so that what is read back can be
/// checked against it.
#[derive(Default)]
struct Model {
    payloads: Vec<Vec<u8>>,
}

impl Model {
    fn last(&self) -> u64 {
        self.payloads.len() as u64
    }

    /// The next `count` records, which are remembered as appended.
    fn next(&mut self, count: u64) -> Records {
        let mut records = Records::new();
        for _ in 0..count {
            let bytes = payload(self.last() + 1);
            records.push(&bytes);
            self.payloads.push(bytes);
        }
        records
    }

    fn expect(&self, seen: &[(Lsn, Vec<u8>)], from: u64, rule: &str) {
        let to = self.last();
        let want = (to + 1).saturating_sub(from) as usize;
        if seen.len() != want {
            panic!(
                "{rule}: expected records {from} to {to}, got {} records",
                seen.len()
            );
        }
        for (i, (lsn, bytes)) in seen.iter().enumerate() {
            let at = from + i as u64;
            if *lsn != Lsn(at) {
                panic!("{rule}: expected record {at} next, got record {lsn}");
            }
            if *bytes != self.payloads[(at - 1) as usize] {
                panic!("{rule}: record {at} does not hold what was appended");
            }
        }
    }
}

/// The rule that an append in flight shows nowhere. Both halves of the
/// suite check it.
const UNSEEN: &str = "a reader does not see an append until it is reported durable";

/// Polls until the append in flight completes, letting time pass with
/// `tick` after every poll that finds it pending. Panics if it never does.
fn finish(log: &mut dyn Log, tick: &mut dyn FnMut(), rule: &str) -> Result<Lsn, LogError> {
    for _ in 0..200_000 {
        if let Some(outcome) = log.poll_append() {
            return outcome;
        }
        tick();
    }
    panic!("{rule}: an append never completed");
}

fn append(log: &mut dyn Log, model: &mut Model, count: u64, tick: &mut dyn FnMut(), rule: &str) {
    let records = model.next(count);
    if let Err(e) = log.begin_append(&records) {
        panic!("{rule}: an append of {count} records was turned down: {e}");
    }
    match finish(log, tick, rule) {
        Ok(lsn) => assert_eq!(lsn, Lsn(model.last()), "{rule}: the position reported"),
        Err(e) => panic!("{rule}: an append of {count} records failed: {e}"),
    }
    assert_eq!(log.last(), Lsn(model.last()), "{rule}: the last position");
}

fn collect(log: &mut dyn Log, from: Lsn, rule: &str) -> Vec<(Lsn, Vec<u8>)> {
    let mut seen = Vec::new();
    if let Err(e) = log.replay(from, &mut |lsn, bytes| {
        seen.push((lsn, bytes.to_vec()));
        Ok(())
    }) {
        panic!("{rule}: replay from {from} failed: {e}");
    }
    seen
}

fn read(
    reader: &mut dyn LogReader,
    from: u64,
    max: usize,
    rule: &str,
) -> (Lsn, Vec<(Lsn, Vec<u8>)>) {
    let mut seen = Vec::new();
    let next = reader
        .read(Lsn(from), max, &mut |lsn, bytes| {
            seen.push((lsn, bytes.to_vec()));
            Ok(())
        })
        .unwrap_or_else(|e| panic!("{rule}: reading from {from} failed: {e}"));
    (next, seen)
}

/// Whether a [`Log`] under test belongs to a single-node store or a
/// replication group that accepts membership-change group records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogKind<'a> {
    /// Single-node log: [`Log::begin_change`] must fail with
    /// [`io::ErrorKind::Unsupported`] without stopping the log or disturbing
    /// later appends.
    Single,
    /// Replicated log: [`Log::begin_change`] with the supplied encoded group
    /// record must succeed, refuse overlapping appends with [`LogError::Busy`],
    /// and complete at the next consecutive position.
    Replicated(&'a [u8]),
}

/// Runs the conformance suite for [`Log`] against the single-node log `open`
/// returns.
///
/// Every call to `open` must open the same log again, as a restart would.
/// The suite drops the instance it holds before it asks for the next one,
/// and expects the log to be empty when it starts.
///
/// These are the rules that can be checked without a crash. They cannot
/// tell a log that syncs what it reports from one that never does: a log
/// that keeps its records in a directory has to pass [`check_log_on_disk`],
/// which runs these rules too.
///
/// Shorthand for [`check_log_kind`] with [`LogKind::Single`].
pub fn check_log(open: &mut dyn FnMut() -> Box<dyn Log>) {
    check_log_kind(open, LogKind::Single);
}

/// Runs the conformance suite for [`Log`] with the [`Log::begin_change`] rule
/// matching `kind`.
pub fn check_log_kind(open: &mut dyn FnMut() -> Box<dyn Log>, kind: LogKind<'_>) {
    rules(
        open,
        &mut || std::thread::sleep(std::time::Duration::from_micros(50)),
        kind,
    );
}

/// The rules that need no crash. `tick` lets time pass while the suite
/// waits for an append.
fn rules(open: &mut dyn FnMut() -> Box<dyn Log>, tick: &mut dyn FnMut(), kind: LogKind<'_>) {
    let mut log = open();
    let mut model = Model::default();

    let rule = "an empty log has no last record and its first is position 1";
    assert_eq!(log.last(), Lsn::ZERO, "{rule}");
    assert_eq!(log.first(), Lsn(1), "{rule}");
    assert!(collect(log.as_mut(), Lsn(1), rule).is_empty(), "{rule}");
    assert!(log.max_batch() > 0, "a log takes batches of some size");

    let rule = "nothing is in flight before an append begins";
    assert!(log.poll_append().is_none(), "{rule}");

    let rule = "records get consecutive positions starting at 1";
    append(log.as_mut(), &mut model, 1, tick, rule);
    append(log.as_mut(), &mut model, 5, tick, rule);
    assert_eq!(log.last(), Lsn(6), "{rule}");
    assert_eq!(log.first(), Lsn(1), "{rule}");

    let rule = "the outcome of an append is reported once";
    assert!(log.poll_append().is_none(), "{rule}");

    let rule = "only one append may be in flight";
    log.begin_append(&model.next(2))
        .unwrap_or_else(|e| panic!("{rule}: {e}"));
    match log.begin_append(&batch(100, 1)) {
        Err(LogError::Busy) => {}
        Err(e) => panic!("{rule}: the second append failed with {e} instead of Busy"),
        Ok(()) => panic!("{rule}: a second append was taken"),
    }
    match finish(log.as_mut(), tick, rule) {
        Ok(lsn) => assert_eq!(lsn, Lsn(8), "{rule}: the first append is not disturbed"),
        Err(e) => panic!("{rule}: the first append failed: {e}"),
    }

    let rule = "an append of no records changes nothing and reports the last position";
    log.begin_append(&Records::new())
        .unwrap_or_else(|e| panic!("{rule}: {e}"));
    match finish(log.as_mut(), tick, rule) {
        Ok(lsn) => assert_eq!(lsn, Lsn(8), "{rule}"),
        Err(e) => panic!("{rule}: {e}"),
    }
    assert_eq!(log.last(), Lsn(8), "{rule}");

    let rule = "replay visits every record from the position asked, in order";
    model.expect(&collect(log.as_mut(), Lsn(1), rule), 1, rule);
    model.expect(&collect(log.as_mut(), Lsn(5), rule), 5, rule);
    model.expect(&collect(log.as_mut(), Lsn(8), rule), 8, rule);
    assert!(collect(log.as_mut(), Lsn(9), rule).is_empty(), "{rule}");

    let rule = "replay stops with the error its visitor returns";
    let mut visited = 0;
    let stopped = log.replay(Lsn(1), &mut |_, _| {
        visited += 1;
        if visited == 3 {
            Err(LogError::Busy)
        } else {
            Ok(())
        }
    });
    assert!(stopped.is_err(), "{rule}");
    assert_eq!(visited, 3, "{rule}");

    let rule = "a batch over the limit is turned down and the log carries on";
    let limit = log.max_batch();
    if limit < (16 << 20) {
        let mut big = Records::new();
        big.push(&vec![7u8; limit]);
        match log.begin_append(&big) {
            Err(LogError::Stopped) => panic!("{rule}: the log stopped"),
            Err(_) => {}
            Ok(()) => panic!("{rule}: a batch of {} bytes was taken", big.framed_len()),
        }
        assert!(
            log.poll_append().is_none(),
            "{rule}: nothing is in flight after it"
        );
        assert_eq!(log.last(), Lsn(8), "{rule}");
        let most = vec![9u8; limit - 4];
        let mut records = Records::new();
        records.push(&most);
        model.payloads.push(most);
        log.begin_append(&records)
            .unwrap_or_else(|e| panic!("{rule}: a batch at the limit: {e}"));
        match finish(log.as_mut(), tick, rule) {
            Ok(lsn) => assert_eq!(lsn, Lsn(9), "{rule}"),
            Err(e) => panic!("{rule}: a batch at the limit failed: {e}"),
        }
    }
    append(log.as_mut(), &mut model, 3, tick, rule);
    model.expect(&collect(log.as_mut(), Lsn(1), rule), 1, rule);

    let rule = "a reader sees durable records and nothing else";
    let mut reader = log.reader().unwrap_or_else(|e| panic!("{rule}: {e}"));
    let end = model.last();
    assert_eq!(reader.last(), Lsn(end), "{rule}");
    let (next, seen) = read(reader.as_mut(), end - 2, 2, rule);
    assert_eq!(next, Lsn(end), "{rule}: it reads no more than asked");
    assert_eq!(seen.len(), 2, "{rule}");
    assert_eq!(seen[0].0, Lsn(end - 2), "{rule}");
    let (next, seen) = read(reader.as_mut(), end + 1, 10, rule);
    assert_eq!(
        next,
        Lsn(end + 1),
        "{rule}: reading at the end returns the position asked"
    );
    assert!(seen.is_empty(), "{rule}");

    let rule = UNSEEN;
    log.begin_append(&model.next(4))
        .unwrap_or_else(|e| panic!("{rule}: {e}"));
    // The append is in flight until a poll reports it. Until then nothing
    // shows it: no reader, and not the log's own last position. `end` is
    // still the last record reported.
    assert_eq!(reader.last(), Lsn(end), "{rule}");
    let (next, seen) = read(reader.as_mut(), end + 1, 100, rule);
    assert_eq!(
        next,
        Lsn(end + 1),
        "{rule}: a read past the last record reported finds nothing"
    );
    assert!(seen.is_empty(), "{rule}");
    assert_eq!(log.last(), Lsn(end), "{rule}: the log's own last position");
    match finish(log.as_mut(), tick, rule) {
        Ok(lsn) => assert_eq!(lsn, Lsn(model.last()), "{rule}"),
        Err(e) => panic!("{rule}: {e}"),
    }
    assert_eq!(
        reader.last(),
        Lsn(model.last()),
        "{rule}: it follows the writer"
    );
    let (next, seen) = read(reader.as_mut(), 1, usize::MAX, rule);
    assert_eq!(next, Lsn(model.last() + 1), "{rule}");
    model.expect(&seen, 1, rule);
    drop(reader);

    let rule = "a log that is opened again holds what was durable";
    drop(log);
    let mut log = open();
    assert_eq!(log.last(), Lsn(model.last()), "{rule}");
    assert_eq!(log.first(), Lsn(1), "{rule}");
    model.expect(&collect(log.as_mut(), Lsn(1), rule), 1, rule);
    append(
        log.as_mut(),
        &mut model,
        2,
        tick,
        "appends carry on after a log is opened again",
    );

    let rule = "releasing keeps every record from the position given";
    // Enough records that a log made of segments has whole ones to drop.
    while model.last() < 400 {
        append(log.as_mut(), &mut model, 20, tick, rule);
    }
    let last = model.last();
    let keep_from = last - 50;
    log.release_before(Lsn(keep_from))
        .unwrap_or_else(|e| panic!("{rule}: {e}"));
    let first = log.first();
    assert!(
        first <= Lsn(keep_from),
        "{rule}: first is {first}, asked to keep from {keep_from}"
    );
    assert!(first >= Lsn(1), "{rule}");
    assert_eq!(log.last(), Lsn(last), "{rule}");
    model.expect(&collect(log.as_mut(), first, rule), first.0, rule);
    model.expect(
        &collect(log.as_mut(), Lsn(keep_from), rule),
        keep_from,
        rule,
    );
    if first > Lsn(1) {
        let rule = "replay from a released position is an error, not a silent skip";
        let res = log.replay(Lsn(first.0 - 1), &mut |_, _| Ok(()));
        assert!(res.is_err(), "{rule}");
    }

    let rule = "a release holds across a restart, and so does what was kept";
    drop(log);
    let mut log = open();
    assert_eq!(log.last(), Lsn(last), "{rule}");
    assert!(log.first() <= Lsn(keep_from), "{rule}");
    assert!(
        log.first() >= first,
        "{rule}: released records do not come back"
    );
    let from = log.first();
    model.expect(&collect(log.as_mut(), from, rule), from.0, rule);
    append(log.as_mut(), &mut model, 1, tick, rule);

    let rule = "a reader can release too";
    let mut reader = log.reader().unwrap_or_else(|e| panic!("{rule}: {e}"));
    reader
        .release_before(Lsn(last))
        .unwrap_or_else(|e| panic!("{rule}: {e}"));
    assert!(log.first() <= Lsn(last), "{rule}");
    model.expect(&collect(log.as_mut(), Lsn(last), rule), last, rule);

    match kind {
        LogKind::Single => {
            let rule = "a single-node log refuses begin_change as Unsupported without stopping";
            let mut rec = Vec::new();
            put_group_record(&mut rec, Timestamp(1), b"change")
                .unwrap_or_else(|e| panic!("{rule}: {e}"));
            match log.begin_change(&rec) {
                Err(LogError::Io(e)) if e.kind() == io::ErrorKind::Unsupported => {}
                Err(e) => panic!("{rule}: expected Unsupported I/O error, got {e}"),
                Ok(()) => panic!("{rule}: begin_change was accepted"),
            }
            assert!(log.poll_append().is_none(), "{rule}");
            append(log.as_mut(), &mut model, 1, tick, rule);
        }
        LogKind::Replicated(rec) => {
            let rule = "a replicated log accepts begin_change alone at the next position";
            let before = log.last();
            log.begin_change(rec)
                .unwrap_or_else(|e| panic!("{rule}: {e}"));
            match log.begin_append(&batch(200, 1)) {
                Err(LogError::Busy) => {}
                Err(e) => panic!("{rule}: begin_append while change in flight gave {e}"),
                Ok(()) => panic!("{rule}: begin_append while change in flight succeeded"),
            }
            match log.begin_change(rec) {
                Err(LogError::Busy) => {}
                Err(e) => panic!("{rule}: second begin_change while in flight gave {e}"),
                Ok(()) => panic!("{rule}: second begin_change while in flight succeeded"),
            }
            match finish(log.as_mut(), tick, rule) {
                Ok(lsn) => assert_eq!(lsn, before.next(), "{rule}"),
                Err(e) => panic!("{rule}: begin_change failed: {e}"),
            }
            assert_eq!(log.last(), before.next(), "{rule}");
            assert!(log.poll_append().is_none(), "{rule}");
            let got = collect(log.as_mut(), before.next(), rule);
            assert_eq!(got, vec![(before.next(), rec.to_vec())], "{rule}");
        }
    }
}

// ---- the rules that take a power cut

/// The directory, on the suite's disk, that the log under test is opened in.
const DIR: &str = "log";

/// The shortest and the longest time a write and its sync take on the
/// suite's disk.
const LATENCY: (Nanos, Nanos) = (200_000, 400_000);

/// How far the clock moves between two polls for an append the suite waits
/// for.
const TICK: Nanos = 50_000;

/// How far the clock moves between two polls for an append the suite means
/// to leave in flight. Three of these are less than the shortest write.
const STEP: Nanos = 40_000;

/// The rounds [`check_log_on_disk`] runs, each on a disk of its own, with
/// its number for a seed.
const ROUNDS: u64 = 36;

/// The events of one round, after the ones every round begins with.
const EVENTS: u64 = 60;

const EMPTY: &str = "a log opens empty in an empty directory";
const CARRIES_ON: &str = "appends carry on from what a log holds when it is opened";
const STAYS: &str = "records reported durable are still there after a power cut";
const WHOLE: &str = "after a power cut during an append, the log holds the records reported \
                     durable and all of the append or none of it";
const RESTARTED: &str = "after its process died during an append, a log opens with the records \
                         reported durable and all of the append or none of it";
const SHOWN: &str = "what a log shows when it is opened survives a power cut";
const RELEASED: &str = "after a release, the records from the position kept are still there";
const FAILED: &str = "an append that failed stops the log, and is in the log whole or not at all";
const CLOSED: &str = "a log that was closed holds every record reported durable";

/// What a power cut does, in one round, to the writes that were not synced.
#[derive(Copy, Clone, Debug)]
enum Unsynced {
    /// Every one of them is lost whole.
    Lost,
    /// Every one of them is torn: each sector it touches gets its new bytes
    /// or keeps its old ones.
    Torn,
    /// Each of them is kept whole, lost whole or torn.
    Mixed,
}

/// Maximum retries of a read/open call after an injected transient fault
/// before falling back to clean I/O (keeping `short_read` enabled).
const MAX_TRANSIENT_RETRIES: usize = 4;

/// The faults of the suite's disk during one round.
///
/// Always exercises `short_read`, `read_fail`, `dir_sync_fail`, and
/// `crash_lose_dir`. Enables `crash_tear_block` when the log pads its files
/// to `dir.write_unit()` (4 KiB on the simulated disk). No write and no sync
/// fails by chance: the one sync the suite wants to fail, it fails by name.
///
/// A torn write leaves no sector scrambled. Whether a log lives through
/// that depends on whether it pads its batches to the sectors of the device
/// it is on, which is a matter of how it is set up and not of this
/// interface.
fn faults_for(unsynced: Unsynced, tear_block: bool, transient: bool) -> Faults {
    let (crash_keep, crash_tear) = match unsynced {
        Unsynced::Lost => ((0, 1), (0, 1)),
        Unsynced::Torn => ((0, 1), (1, 1)),
        Unsynced::Mixed => ((1, 3), (1, 2)),
    };
    Faults {
        sync_fail: (0, 1),
        write_fail: (0, 1),
        latency: LATENCY,
        crash_keep,
        crash_tear,
        crash_scramble: (0, 1),
        flush_fail: (0, 1),
        short_read: (1, 3),
        read_fail: if transient { (1, 25) } else { (0, 1) },
        dir_sync_fail: if transient { (1, 8) } else { (0, 1) },
        crash_lose_dir: (1, 2),
        crash_tear_block: if tear_block { (1, 2) } else { (0, 1) },
        ..Faults::default()
    }
}

/// Opens the log under test in a directory of the suite's disk.
type Opener<'a> = &'a mut dyn FnMut(Arc<dyn Dir>) -> Result<Box<dyn Log>, LogError>;

/// Runs the conformance suite for [`Log`] against a log that keeps its
/// records in a directory: the rules of [`check_log`], and then the rules
/// that only a power cut can test.
///
/// `open` opens the log in the directory it is given, which is empty the
/// first time, and must open the same log again when it is given the same
/// directory again. The directory is on a simulated disk that the suite
/// owns. Time on that disk passes only when the suite says so, so `open`
/// must return the log itself and not something that moves a clock.
///
/// The suite cuts the power with the log at rest and with an append in
/// flight, lets the process die with an append in flight, fails a sync,
/// releases and closes, and after each opens the log again. During the power-
/// cut rounds it also injects `short_read`, `read_fail`, `dir_sync_fail`,
/// `crash_lose_dir` (with the parent root synced once before opening so only
/// subdirectories created by the log are at risk), and `crash_tear_block` when
/// non-empty files produced by the log are aligned to `dir.write_unit()`
/// (4 KiB on the simulated disk). Transient `LogError::Io` returns are
/// accepted only when a matching disk fault counter increased during the call;
/// `open` and `holds` retry briefly before falling back to clean I/O (with
/// `short_read` still enabled) to guarantee forward progress.
///
/// It panics with
/// the rule that was broken, the seed of the round and what that round's
/// power cuts do to writes that were not synced:
///
/// * Records reported durable are still there after a power cut.
/// * A reader does not see an append until it is reported durable, and
///   neither does the log's own last position.
/// * After a power cut or the death of the process during an append, the
///   log holds the records reported durable and all of the append or none
///   of it.
/// * What a log shows when it is opened survives a power cut.
/// * After a release, the records from the position kept are still there.
/// * An append that failed stops the log, and is in the log whole or not
///   at all.
#[allow(
    clippy::type_complexity,
    reason = "the function that opens the log is spelled out for callers to copy"
)]
pub fn check_log_on_disk(open: &mut dyn FnMut(Arc<dyn Dir>) -> Result<Box<dyn Log>, LogError>) {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(0, clock.clone());
    disk.set_faults(faults_for(Unsynced::Mixed, false, false));
    rules(
        &mut || open(disk.dir(DIR)).unwrap_or_else(|e| panic!("the log did not open: {e}")),
        &mut || clock.advance(TICK),
        LogKind::Single,
    );
    for seed in 1..=ROUNDS {
        run_round(open, seed);
    }
}

/// One round of events on a disk of its own.
fn run_round(opener: Opener<'_>, seed: u64) {
    // The first round loses every unsynced write, which is what a log that
    // syncs too little can least afford.
    let unsynced = match seed % 3 {
        1 => Unsynced::Lost,
        2 => Unsynced::Torn,
        _ => Unsynced::Mixed,
    };
    let mut round = Round::new(opener, seed, unsynced);
    let mut log = round.open(EMPTY);
    round.recovered(log.as_mut(), None, EMPTY);

    // Every round begins with the same three events, with no chance in
    // them, so that a log with one of the plain faults fails in the first
    // round and on the rule that names its fault.
    log = round.append(log);
    round.detect_tear_block();
    log = round.power_cut(log, None, None, STAYS);
    log = round.cut_in_flight(log, 3, 0);
    log = round.death_in_flight(log, 0, true);

    for _ in 0..EVENTS {
        log = match round.rng.below(12) {
            0..=4 => round.append(log),
            5 => round.power_cut(log, None, None, STAYS),
            6 | 7 => {
                let polls = round.rng.below(4);
                round.cut_in_flight(log, 1, polls)
            }
            8 => {
                let polls = round.rng.below(4);
                let cut = round.rng.chance(1, 2);
                round.death_in_flight(log, polls, cut)
            }
            9 => round.release(log),
            10 => round.failed_sync(log),
            _ => round.close(log),
        };
    }
    drop(round.power_cut(log, None, None, STAYS));
}

/// A round under way: the disk, and what the log under test has been told
/// to hold.
struct Round<'a> {
    opener: Opener<'a>,
    disk: SimDisk,
    clock: SimClock,
    rng: Rng,
    seed: u64,
    unsynced: Unsynced,
    /// Whether `crash_tear_block` is enabled for this round.
    tear_block: bool,
    /// The payloads of the records reported durable, by position.
    held: Vec<Vec<u8>>,
    /// The position the log was last asked to keep its records from.
    keep_from: u64,
    /// The payloads made so far, so that no two are alike.
    made: u64,
}

enum FlyOutcome {
    Flying(Vec<Vec<u8>>),
    Reported,
    TransientFailed(Vec<Vec<u8>>),
}

impl<'a> Round<'a> {
    fn new(opener: Opener<'a>, seed: u64, unsynced: Unsynced) -> Round<'a> {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(seed, clock.clone());
        // Sync the root once after creating DIR so crash_lose_dir only puts
        // subdirectories created by the Log inside DIR at risk, never DIR itself.
        let _ = disk.dir(DIR);
        disk.undisturbed(|| {
            disk.dir("").sync().expect("sync root directory");
        });
        disk.set_faults(faults_for(unsynced, false, true));
        Round {
            opener,
            disk,
            clock,
            // Not the sequence the disk draws from.
            rng: Rng::new(!seed),
            seed,
            unsynced,
            tear_block: false,
            held: Vec::new(),
            keep_from: 1,
            made: 0,
        }
    }

    fn transient_increased(&self, before: &SimStats) -> bool {
        let after = self.disk.stats();
        after.failed_reads > before.failed_reads
            || after.failed_dir_syncs > before.failed_dir_syncs
            || after.failed_syncs > before.failed_syncs
            || after.failed_writes > before.failed_writes
            || after.no_room > before.no_room
    }

    fn with_clean_io<T>(&self, f: impl FnOnce() -> T) -> T {
        let prev = self.disk.faults();
        self.disk
            .set_faults(faults_for(self.unsynced, self.tear_block, false));
        let out = f();
        self.disk.set_faults(prev);
        out
    }

    fn detect_tear_block(&mut self) {
        let unit = self.disk.dir(DIR).write_unit() as u64;
        if unit < 4096 {
            return;
        }
        let aligned = self.disk.undisturbed(|| {
            let dir = self.disk.dir(DIR);
            let Ok(names) = dir.list() else {
                return false;
            };
            let mut saw_non_empty = false;
            for name in names {
                let Ok(file) = dir.open(&name) else {
                    return false;
                };
                let Ok(len) = file.len() else {
                    return false;
                };
                if len > 0 {
                    saw_non_empty = true;
                    if !len.is_multiple_of(unit) {
                        return false;
                    }
                }
            }
            saw_non_empty
        });
        if aligned {
            self.tear_block = true;
            self.disk.set_faults(faults_for(self.unsynced, true, true));
        }
    }

    /// Panics with the rule that was broken, what was seen, and what it
    /// takes to see it again.
    fn broke(&self, rule: &str, seen: &str) -> ! {
        panic!(
            "{rule}: {seen} (seed {}, unsynced writes: {:?})",
            self.seed, self.unsynced
        );
    }

    /// The position of the last record reported durable.
    fn last(&self) -> u64 {
        self.held.len() as u64
    }

    fn open(&mut self, rule: &str) -> Box<dyn Log> {
        for _ in 0..MAX_TRANSIENT_RETRIES {
            let before = self.disk.stats();
            match (self.opener)(self.disk.dir(DIR)) {
                Ok(log) => return log,
                Err(LogError::Io(_)) if self.transient_increased(&before) => {
                    if self.disk.stats().failed_dir_syncs > before.failed_dir_syncs {
                        // A failed directory sync leaves directory changes in
                        // doubt; a later sync cannot save them, so settle via
                        // crash before reopening.
                        self.disk.crash();
                    }
                    continue;
                }
                Err(e) => self.broke(rule, &format!("the log did not open: {e}")),
            }
        }
        let prev = self.disk.faults();
        self.disk
            .set_faults(faults_for(self.unsynced, self.tear_block, false));
        let res = (self.opener)(self.disk.dir(DIR));
        self.disk.set_faults(prev);
        match res {
            Ok(log) => log,
            Err(e) => self.broke(rule, &format!("the log did not open: {e}")),
        }
    }

    fn reader(&self, log: &dyn Log, rule: &str) -> Box<dyn LogReader> {
        for _ in 0..MAX_TRANSIENT_RETRIES {
            let before = self.disk.stats();
            match log.reader() {
                Ok(reader) => return reader,
                Err(LogError::Io(_)) if self.transient_increased(&before) => continue,
                Err(e) => self.broke(rule, &format!("the log gave no reader: {e}")),
            }
        }
        match self.with_clean_io(|| log.reader()) {
            Ok(reader) => reader,
            Err(e) => self.broke(rule, &format!("the log gave no reader: {e}")),
        }
    }

    /// The payloads of the next batch: `least` records or a few more, most
    /// of them small and now and then one that spans sectors. Together they
    /// are within the limit of the log.
    fn payloads(&mut self, log: &dyn Log, least: u64) -> Vec<Vec<u8>> {
        let mut room = log.max_batch();
        let count = self.rng.range(least, least + 4);
        let mut payloads = Vec::new();
        for _ in 0..count {
            if room < 4 {
                break;
            }
            let len = if self.rng.chance(1, 6) {
                self.rng.range(400, 1800)
            } else {
                self.rng.below(200)
            };
            let len = (len as usize).min(room - 4);
            room -= len + 4;
            self.made += 1;
            let made = self.made;
            let mut bytes: Vec<u8> = (0..len)
                .map(|j| (made as usize * 131 + j * 7) as u8)
                .collect();
            let stamp = made.to_le_bytes();
            let stamped = len.min(stamp.len());
            bytes[..stamped].copy_from_slice(&stamp[..stamped]);
            payloads.push(bytes);
        }
        payloads
    }

    fn begin(&self, log: &mut dyn Log, payloads: &[Vec<u8>]) -> Result<(), LogError> {
        let mut records = Records::new();
        for bytes in payloads {
            records.push(bytes);
        }
        log.begin_append(&records)
    }

    /// Polls, with time passing, until the append in flight completes.
    fn finish(&self, log: &mut dyn Log, rule: &str) -> Result<Lsn, LogError> {
        for _ in 0..10_000 {
            if let Some(outcome) = log.poll_append() {
                return outcome;
            }
            self.clock.advance(TICK);
        }
        self.broke(rule, "an append never completed");
    }

    /// Takes a batch that the log reported durable, with `lsn` for its last
    /// record, as held from now on.
    fn reported(&mut self, log: &dyn Log, payloads: Vec<Vec<u8>>, lsn: Lsn, rule: &str) {
        self.held.extend(payloads);
        let last = self.last();
        if lsn != Lsn(last) || log.last() != lsn {
            self.broke(
                rule,
                &format!(
                    "an append that ends at {last} was reported at {lsn}, and the log's last \
                     position is then {}",
                    log.last()
                ),
            );
        }
    }

    /// One append, from its beginning to its report. If a transient disk fault
    /// causes an `Io` error, reopens and checks recovery invariants.
    fn append(&mut self, mut log: Box<dyn Log>) -> Box<dyn Log> {
        let rule = CARRIES_ON;
        let payloads = self.payloads(log.as_ref(), 1);
        let before = self.disk.stats();
        let outcome = match self.begin(log.as_mut(), &payloads) {
            Ok(()) => self.finish(log.as_mut(), rule),
            Err(e) => Err(e),
        };
        match outcome {
            Ok(lsn) => {
                self.reported(log.as_ref(), payloads, lsn, rule);
                log
            }
            Err(LogError::Io(_)) if self.transient_increased(&before) => {
                if self.disk.stats().failed_dir_syncs > before.failed_dir_syncs {
                    self.disk.crash();
                }
                drop(log);
                let mut log = self.open(rule);
                self.recovered(log.as_mut(), Some(payloads), rule);
                log
            }
            Err(e) => self.broke(rule, &format!("an append failed: {e}")),
        }
    }

    /// With an append in flight, nothing shows more than was reported
    /// durable: no reader, and not the log's own last position.
    fn unseen(&self, log: &dyn Log, reader: &mut dyn LogReader) {
        let last = self.last();
        if reader.last() != Lsn(last) || log.last() != Lsn(last) {
            self.broke(
                UNSEEN,
                &format!(
                    "{last} records were reported durable, a reader's last position is {} and \
                     the log's is {}",
                    reader.last(),
                    log.last()
                ),
            );
        }
        let mut seen = 0u64;
        let before = self.disk.stats();
        let read = reader.read(Lsn(last + 1), usize::MAX, &mut |_, _| {
            seen += 1;
            Ok(())
        });
        let read = match read {
            Err(LogError::Io(_)) if self.transient_increased(&before) => {
                seen = 0;
                self.with_clean_io(|| {
                    reader.read(Lsn(last + 1), usize::MAX, &mut |_, _| {
                        seen += 1;
                        Ok(())
                    })
                })
            }
            other => other,
        };
        match read {
            Ok(next) if next == Lsn(last + 1) && seen == 0 => {}
            Ok(next) => self.broke(
                UNSEEN,
                &format!(
                    "{last} records were reported durable, and a read from the next position \
                     visited {seen} records and returned {next}"
                ),
            ),
            Err(e) => self.broke(UNSEEN, &format!("a read at the end failed: {e}")),
        }
    }

    /// Begins an append of at least `least` records and leaves it in
    /// flight, after `polls` polls that come too early for a write to have
    /// ended. A log that reports it durable that early is taken at its word.
    fn fly(
        &mut self,
        log: &mut dyn Log,
        reader: &mut dyn LogReader,
        least: u64,
        polls: u64,
        rule: &str,
    ) -> FlyOutcome {
        let payloads = self.payloads(log, least);
        let before = self.disk.stats();
        if let Err(e) = self.begin(log, &payloads) {
            if matches!(e, LogError::Io(_)) && self.transient_increased(&before) {
                return FlyOutcome::TransientFailed(payloads);
            }
            self.broke(rule, &format!("an append was turned down: {e}"));
        }
        self.unseen(log, reader);
        for _ in 0..polls {
            self.clock.advance(STEP);
            let before = self.disk.stats();
            match log.poll_append() {
                None => self.unseen(log, reader),
                Some(Ok(lsn)) => {
                    self.reported(log, payloads, lsn, rule);
                    return FlyOutcome::Reported;
                }
                Some(Err(LogError::Io(_))) if self.transient_increased(&before) => {
                    return FlyOutcome::TransientFailed(payloads);
                }
                Some(Err(e)) => self.broke(rule, &format!("an append failed: {e}")),
            }
        }
        FlyOutcome::Flying(payloads)
    }

    /// Checks a log that was just opened. It ends with the records reported
    /// durable or, if `flying` was in flight when the log before it went
    /// away, with all of that batch after them. Whatever it ends with, it
    /// has now shown, and so that is what is held from here on.
    fn recovered(&mut self, log: &mut dyn Log, flying: Option<Vec<Vec<u8>>>, rule: &str) {
        let reported = self.last();
        let last = log.last().0;
        let flight = match &flying {
            Some(batch) => format!("an append of {} records was in flight", batch.len()),
            None => "no append was in flight".to_string(),
        };
        match flying {
            _ if last == reported => {}
            Some(batch) if last == reported + batch.len() as u64 => self.held.extend(batch),
            _ => self.broke(
                rule,
                &format!(
                    "{reported} records were reported durable, {flight}, and the log now ends \
                     at {last}"
                ),
            ),
        }
        self.holds(log, rule);
    }

    /// Checks that the log, and a reader of it, hold the records reported
    /// durable, from a first position that is no later than the log was
    /// asked to keep.
    fn holds(&self, log: &mut dyn Log, rule: &str) {
        let last = self.last();
        let first = log.first().0;
        if log.last() != Lsn(last) {
            self.broke(
                rule,
                &format!(
                    "{last} records were reported durable and the log ends at {}",
                    log.last()
                ),
            );
        }
        if !(1..=self.keep_from).contains(&first) {
            self.broke(
                rule,
                &format!(
                    "the log was asked to keep its records from {} and its first is {first}",
                    self.keep_from
                ),
            );
        }
        let mut seen = Vec::new();
        let mut replay_ok = false;
        for _ in 0..MAX_TRANSIENT_RETRIES {
            seen.clear();
            let before = self.disk.stats();
            match log.replay(Lsn(first), &mut |lsn, bytes| {
                seen.push((lsn, bytes.to_vec()));
                Ok(())
            }) {
                Ok(()) => {
                    replay_ok = true;
                    break;
                }
                Err(LogError::Io(_)) if self.transient_increased(&before) => continue,
                Err(e) => self.broke(rule, &format!("replay from {first} failed: {e}")),
            }
        }
        if !replay_ok {
            seen.clear();
            if let Err(e) = self.with_clean_io(|| {
                log.replay(Lsn(first), &mut |lsn, bytes| {
                    seen.push((lsn, bytes.to_vec()));
                    Ok(())
                })
            }) {
                self.broke(rule, &format!("replay from {first} failed: {e}"));
            }
        }
        self.same(&seen, first, "replay", rule);

        let mut reader = self.reader(log, rule);
        if reader.last() != Lsn(last) {
            self.broke(
                rule,
                &format!(
                    "{last} records were reported durable and a reader's last position is {}",
                    reader.last()
                ),
            );
        }
        let mut seen = Vec::new();
        let mut read_next = None;
        for _ in 0..MAX_TRANSIENT_RETRIES {
            seen.clear();
            let before = self.disk.stats();
            match reader.read(Lsn(first), usize::MAX, &mut |lsn, bytes| {
                seen.push((lsn, bytes.to_vec()));
                Ok(())
            }) {
                Ok(next) => {
                    read_next = Some(next);
                    break;
                }
                Err(LogError::Io(_)) if self.transient_increased(&before) => continue,
                Err(e) => self.broke(rule, &format!("a read from {first} failed: {e}")),
            }
        }
        let next = match read_next {
            Some(next) => next,
            None => {
                seen.clear();
                match self.with_clean_io(|| {
                    reader.read(Lsn(first), usize::MAX, &mut |lsn, bytes| {
                        seen.push((lsn, bytes.to_vec()));
                        Ok(())
                    })
                }) {
                    Ok(next) => next,
                    Err(e) => self.broke(rule, &format!("a read from {first} failed: {e}")),
                }
            }
        };
        if next != Lsn(last + 1) {
            self.broke(
                rule,
                &format!("a read of everything from {first} returned {next}"),
            );
        }
        self.same(&seen, first, "a reader", rule);
    }

    /// Checks what `who` found from position `first` on against the records
    /// reported durable.
    fn same(&self, seen: &[(Lsn, Vec<u8>)], first: u64, who: &str, rule: &str) {
        let held = &self.held[(first - 1) as usize..];
        if seen.len() != held.len() {
            self.broke(
                rule,
                &format!(
                    "{who} found {} records from {first} on, and {} were reported durable",
                    seen.len(),
                    held.len()
                ),
            );
        }
        for (i, ((lsn, bytes), payload)) in seen.iter().zip(held).enumerate() {
            let at = first + i as u64;
            if *lsn != Lsn(at) {
                self.broke(
                    rule,
                    &format!("{who} found record {lsn} in the place of {at}"),
                );
            }
            if bytes != payload {
                self.broke(
                    rule,
                    &format!("{who} found that record {at} does not hold what was appended"),
                );
            }
        }
    }

    /// Cuts the power, opens the log again and checks it. The log and its
    /// reader are alive when the power goes, as they would be.
    fn power_cut(
        &mut self,
        log: Box<dyn Log>,
        reader: Option<Box<dyn LogReader>>,
        flying: Option<Vec<Vec<u8>>>,
        rule: &str,
    ) -> Box<dyn Log> {
        self.disk.crash();
        drop(reader);
        drop(log);
        let mut log = self.open(rule);
        self.recovered(log.as_mut(), flying, rule);
        log
    }

    /// Cuts the power with an append in flight.
    fn cut_in_flight(&mut self, mut log: Box<dyn Log>, least: u64, polls: u64) -> Box<dyn Log> {
        let mut reader = self.reader(log.as_ref(), WHOLE);
        let flying = match self.fly(log.as_mut(), reader.as_mut(), least, polls, WHOLE) {
            FlyOutcome::Flying(batch) => Some(batch),
            FlyOutcome::Reported => None,
            FlyOutcome::TransientFailed(batch) => {
                return self.power_cut(log, Some(reader), Some(batch), WHOLE);
            }
        };
        if flying.is_some() && self.rng.chance(1, 3) {
            // The write and its sync end, and the power goes before anyone
            // has looked.
            self.clock.advance(2 * LATENCY.1);
            self.unseen(log.as_ref(), reader.as_mut());
        }
        self.power_cut(log, Some(reader), flying, WHOLE)
    }

    /// Lets the process die with an append in flight: the log goes away,
    /// and what it had written stays in the cache with nobody to sync it.
    /// The log is opened again, and then, if `cut`, the power goes.
    fn death_in_flight(&mut self, mut log: Box<dyn Log>, polls: u64, cut: bool) -> Box<dyn Log> {
        let mut reader = self.reader(log.as_ref(), RESTARTED);
        let flying = match self.fly(log.as_mut(), reader.as_mut(), 1, polls, RESTARTED) {
            FlyOutcome::Flying(batch) => Some(batch),
            FlyOutcome::Reported => None,
            FlyOutcome::TransientFailed(batch) => Some(batch),
        };
        drop(reader);
        drop(log);
        let mut log = self.open(RESTARTED);
        self.recovered(log.as_mut(), flying, RESTARTED);
        if cut {
            log = self.power_cut(log, None, None, SHOWN);
        }
        log
    }

    /// Releases the records before some position, through the log or
    /// through a reader, and half of the time cuts the power after it.
    fn release(&mut self, mut log: Box<dyn Log>) -> Box<dyn Log> {
        let last = self.last();
        if last < 2 {
            return log;
        }
        let keep = self.rng.range(self.keep_from, last);
        let before = self.disk.stats();
        let released = if self.rng.chance(1, 2) {
            log.release_before(Lsn(keep))
        } else {
            self.reader(log.as_ref(), RELEASED)
                .release_before(Lsn(keep))
        };
        if let Err(e) = released {
            if matches!(e, LogError::Io(_)) && self.transient_increased(&before) {
                self.keep_from = self.keep_from.max(keep);
                if self.disk.stats().failed_dir_syncs > before.failed_dir_syncs {
                    self.disk.crash();
                }
                drop(log);
                let mut log = self.open(RELEASED);
                self.recovered(log.as_mut(), None, RELEASED);
                return log;
            }
            self.broke(RELEASED, &format!("a release before {keep} failed: {e}"));
        }
        self.keep_from = keep;
        self.holds(log.as_mut(), RELEASED);
        if self.rng.chance(1, 2) {
            log = self.power_cut(log, None, None, RELEASED);
        }
        log
    }

    /// Fails the next sync, appends, and then restarts the log or cuts the
    /// power. If the append is reported durable all the same, its records
    /// have to be there afterwards like any others. If it fails, the log is
    /// stopped, and what the append left on the disk is all of it or none.
    fn failed_sync(&mut self, mut log: Box<dyn Log>) -> Box<dyn Log> {
        let payloads = self.payloads(log.as_ref(), 1);
        self.disk.fail_next_syncs(1);
        let outcome = match self.begin(log.as_mut(), &payloads) {
            Ok(()) => self.finish(log.as_mut(), FAILED),
            Err(e) => Err(e),
        };
        // The failure is not left for a later event to meet, if this
        // append did not sync anything.
        self.disk.fail_next_syncs(0);
        let flying = match outcome {
            Ok(lsn) => {
                self.reported(log.as_ref(), payloads, lsn, FAILED);
                None
            }
            Err(_) => {
                let mut one = Records::new();
                one.push(b"after a failure");
                match log.begin_append(&one) {
                    Err(LogError::Stopped) => {}
                    Err(e) => self.broke(
                        FAILED,
                        &format!("the next append failed with {e} instead of Stopped"),
                    ),
                    Ok(()) => self.broke(FAILED, "the next append was taken"),
                }
                Some(payloads)
            }
        };
        if self.rng.chance(1, 2) {
            // The process is started again, on a machine that stayed up.
            drop(log);
            let mut log = self.open(FAILED);
            self.recovered(log.as_mut(), flying, FAILED);
            self.power_cut(log, None, None, SHOWN)
        } else {
            self.power_cut(log, None, flying, FAILED)
        }
    }

    /// Closes the log, as a shutdown in order does, and then cuts the
    /// power or opens the log again.
    fn close(&mut self, mut log: Box<dyn Log>) -> Box<dyn Log> {
        let before = self.disk.stats();
        if let Err(e) = log.close()
            && !(matches!(e, LogError::Io(_)) && self.transient_increased(&before))
        {
            self.broke(
                CLOSED,
                &format!("closing the log with nothing in flight failed: {e}"),
            );
        }
        if self.rng.chance(1, 2) {
            return self.power_cut(log, None, None, CLOSED);
        }
        drop(log);
        let mut log = self.open(CLOSED);
        self.recovered(log.as_mut(), None, CLOSED);
        log
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use zr_base::crc32c;
    use zr_io::File;

    use super::*;

    /// The one file of a [`FileLog`].
    const FILE: &str = "records";

    /// The bytes before the records of a batch: the position of its first
    /// record, how many records it holds, how many bytes they take, and the
    /// checksum of all of it.
    const HEADER: usize = 20;

    fn checksum(first: u64, count: u32, body: &[u8]) -> u32 {
        let mut covered = Vec::with_capacity(16 + body.len());
        covered.extend_from_slice(&first.to_le_bytes());
        covered.extend_from_slice(&count.to_le_bytes());
        covered.extend_from_slice(&(body.len() as u32).to_le_bytes());
        covered.extend_from_slice(body);
        crc32c(&covered)
    }

    /// One batch as it goes into the file: its header, each record with its
    /// length in front, and zero padding up to a multiple of `unit`.
    fn frame<'a>(first: u64, payloads: impl Iterator<Item = &'a [u8]>, unit: usize) -> Vec<u8> {
        let mut body = Vec::new();
        let mut count = 0u32;
        for payload in payloads {
            body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            body.extend_from_slice(payload);
            count += 1;
        }
        let raw_len = HEADER + body.len();
        let padded_len = if unit > 1 {
            raw_len.next_multiple_of(unit)
        } else {
            raw_len
        };
        let mut bytes = Vec::with_capacity(padded_len);
        bytes.extend_from_slice(&first.to_le_bytes());
        bytes.extend_from_slice(&count.to_le_bytes());
        bytes.extend_from_slice(&(body.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&checksum(first, count, &body).to_le_bytes());
        bytes.extend_from_slice(&body);
        bytes.resize(padded_len, 0);
        bytes
    }

    /// The records of the batches of a file, as far as the batches are
    /// whole and in order, and the offset after the last of those.
    fn whole_batches(bytes: &[u8], unit: usize) -> (Vec<&[u8]>, usize) {
        let mut records = Vec::new();
        let mut at = 0;
        'batches: while bytes.len() - at >= HEADER {
            let word = |i: usize| u32::from_le_bytes(bytes[i..i + 4].try_into().expect("4 bytes"));
            let first = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
            let count = word(at + 8);
            let end = at + HEADER + word(at + 12) as usize;
            let padded_end = if unit > 1 {
                at + (end - at).next_multiple_of(unit)
            } else {
                end
            };
            if first != records.len() as u64 + 1 || padded_end > bytes.len() {
                break;
            }
            let body = &bytes[at + HEADER..end];
            if word(at + 16) != checksum(first, count, body) {
                break;
            }
            let mut batch = Vec::new();
            let mut rest = body;
            for _ in 0..count {
                let Some((len, tail)) = rest.split_first_chunk::<4>() else {
                    break 'batches;
                };
                let len = u32::from_le_bytes(*len) as usize;
                if tail.len() < len {
                    break 'batches;
                }
                batch.push(&tail[..len]);
                rest = &tail[len..];
            }
            records.extend(batch);
            at = padded_end;
        }
        (records, at)
    }

    fn content(file: &dyn File) -> Result<Vec<u8>, LogError> {
        let len = file.len().map_err(LogError::Io)? as usize;
        let mut bytes = vec![0; len];
        let mut at = 0;
        while at < len {
            match file.read_at(at as u64, &mut bytes[at..]) {
                Ok(0) => break,
                Ok(n) => at += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(LogError::Io(e)),
            }
        }
        bytes.truncate(at);
        Ok(bytes)
    }

    /// The one thing a [`FileLog`] gets wrong.
    #[derive(Copy, Clone, PartialEq, Eq, Debug)]
    enum Flaw {
        /// It never syncs: an append is reported durable as soon as its
        /// write has reached the cache.
        NeverSyncs,
        /// It syncs its file, but never its directory, so nothing says
        /// that the file's name outlives a crash.
        NeverSyncsItsDirectory,
        /// It shows an append, to its readers and in its own last position,
        /// as soon as the append has begun.
        ShowsAnAppendEarly,
        /// It writes and syncs the first record of a batch on its own,
        /// before the rest.
        SyncsABatchInTwoParts,
        /// When it is opened it shows what its file holds without syncing
        /// it first, though a process that died may have left that in the
        /// cache only.
        OpensWithoutSyncing,
        /// When reading the log file at open fails with an I/O error, it
        /// treats the error as an empty file instead of failing open.
        TreatsFailedReadAsEnd,
    }

    /// A log in one file. Each batch goes into the file in one write, padded
    /// to `file.write_unit()`, with a header that holds its checksum, and is
    /// synced before it is reported. Opening the log cuts off what does not
    /// read back as whole batches. It does everything a log should, but for
    /// the flaw it is given.
    struct FileLog {
        flaw: Option<Flaw>,
        dir: Arc<dyn Dir>,
        file: Box<dyn File>,
        /// Padding granularity reported by `file.write_unit()`.
        unit: usize,
        /// Where the next batch is written.
        end: u64,
        /// The last record shown, to the log's readers too.
        last: Arc<AtomicU64>,
        /// The records and the bytes of the batch in flight.
        flying: Option<(u64, u64)>,
        stopped: bool,
    }

    impl FileLog {
        fn open(flaw: Option<Flaw>, dir: Arc<dyn Dir>) -> Result<FileLog, LogError> {
            let syncs = flaw != Some(Flaw::NeverSyncs);
            let mut file = if dir.exists(FILE).map_err(LogError::Io)? {
                dir.open(FILE).map_err(LogError::Io)?
            } else {
                dir.create(FILE).map_err(LogError::Io)?
            };
            let unit = file.write_unit().max(1);
            // Whether or not this open made the file: the process that did
            // may have died before it synced the directory.
            if syncs && flaw != Some(Flaw::NeverSyncsItsDirectory) {
                dir.sync().map_err(LogError::Io)?;
            }
            let bytes = match content(file.as_ref()) {
                Ok(b) => b,
                Err(LogError::Io(_)) if flaw == Some(Flaw::TreatsFailedReadAsEnd) => Vec::new(),
                Err(e) => return Err(e),
            };
            let (records, end) = whole_batches(&bytes, unit);
            let last = records.len() as u64;
            if syncs && flaw != Some(Flaw::OpensWithoutSyncing) {
                // What the file holds may be in the cache only: left by a
                // process that died before its sync, or by a sync that
                // failed, after which a later sync says nothing about it.
                // So it is written again and synced before it is shown.
                file.write_at(0, &bytes[..end]).map_err(LogError::Io)?;
                file.set_len(end as u64).map_err(LogError::Io)?;
                file.sync().map_err(LogError::Io)?;
            } else {
                file.set_len(end as u64).map_err(LogError::Io)?;
            }
            Ok(FileLog {
                flaw,
                dir,
                file,
                unit,
                end: end as u64,
                last: Arc::new(AtomicU64::new(last)),
                flying: None,
                stopped: false,
            })
        }

        /// Writes `bytes` at the end of what was written for the batch in
        /// flight so far, `written` bytes in.
        fn write(&mut self, written: u64, bytes: &[u8]) -> Result<(), LogError> {
            self.file.write_at(self.end + written, bytes).map_err(|e| {
                self.stopped = true;
                LogError::Io(e)
            })
        }

        fn sync(&mut self) -> Result<(), LogError> {
            if self.flaw == Some(Flaw::NeverSyncs) {
                return Ok(());
            }
            self.file.sync().map_err(|e| {
                self.stopped = true;
                LogError::Io(e)
            })
        }
    }

    #[allow(clippy::type_complexity, reason = "the visitor of LogReader::read")]
    fn visit_file(
        dir: &dyn Dir,
        from: Lsn,
        upto: u64,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let file = dir.open(FILE).map_err(LogError::Io)?;
        let unit = file.write_unit().max(1);
        let bytes = content(file.as_ref())?;
        let (records, _) = whole_batches(&bytes, unit);
        let mut at = from.0;
        while at <= upto {
            let Some(payload) = at.checked_sub(1).and_then(|i| records.get(i as usize)) else {
                return Err(LogError::Corrupt {
                    lsn: Lsn(at),
                    detail: "the file ends before its durable records".into(),
                });
            };
            visit(Lsn(at), payload)?;
            at += 1;
        }
        Ok(Lsn(at))
    }

    impl Log for FileLog {
        fn last(&self) -> Lsn {
            Lsn(self.last.load(Ordering::Acquire))
        }

        fn first(&self) -> Lsn {
            Lsn(1)
        }

        fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
            if self.stopped {
                return Err(LogError::Stopped);
            }
            if self.flying.is_some() {
                return Err(LogError::Busy);
            }
            let count = records.len() as u64;
            let first = self.last().0 + 1;
            let mut written = 0;
            if count > 1 && self.flaw == Some(Flaw::SyncsABatchInTwoParts) {
                let head = frame(first, records.iter().take(1), self.unit);
                self.write(0, &head)?;
                self.sync()?;
                written = head.len() as u64;
                let rest = frame(first + 1, records.iter().skip(1), self.unit);
                self.write(written, &rest)?;
                written += rest.len() as u64;
            } else if count > 0 {
                let bytes = frame(first, records.iter(), self.unit);
                self.write(0, &bytes)?;
                written = bytes.len() as u64;
            }
            self.flying = Some((count, written));
            if self.flaw == Some(Flaw::ShowsAnAppendEarly) {
                self.last.fetch_add(count, Ordering::AcqRel);
            }
            Ok(())
        }

        fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
            let (records, bytes) = self.flying.take()?;
            if let Err(e) = self.sync() {
                return Some(Err(e));
            }
            self.end += bytes;
            if self.flaw != Some(Flaw::ShowsAnAppendEarly) {
                self.last.fetch_add(records, Ordering::AcqRel);
            }
            Some(Ok(self.last()))
        }

        fn replay(
            &mut self,
            from: Lsn,
            visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
        ) -> Result<(), LogError> {
            let last = self.last();
            if from.0 > last.0 + 1 {
                return Err(LogError::OutOfRange(from));
            }
            visit_file(self.dir.as_ref(), from, last.0, visit).map(|_| ())
        }

        fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
            Ok(())
        }

        fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
            Ok(Box::new(FileReader {
                dir: self.dir.clone(),
                last: self.last.clone(),
            }))
        }
    }

    struct FileReader {
        dir: Arc<dyn Dir>,
        last: Arc<AtomicU64>,
    }

    impl LogReader for FileReader {
        fn last(&self) -> Lsn {
            Lsn(self.last.load(Ordering::Acquire))
        }

        fn read(
            &mut self,
            from: Lsn,
            max: usize,
            visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
        ) -> Result<Lsn, LogError> {
            let last = self.last().0;
            if from.0 > last {
                return Ok(from);
            }
            let upto = last.min(from.0.saturating_add(max as u64).saturating_sub(1));
            visit_file(self.dir.as_ref(), from, upto, visit)
        }

        fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
            Ok(())
        }
    }

    fn opened(flaw: Option<Flaw>, dir: Arc<dyn Dir>) -> Result<Box<dyn Log>, LogError> {
        Ok(Box::new(FileLog::open(flaw, dir)?))
    }

    /// Runs the rules that need no crash against a log with `flaw`, on a
    /// disk of its own.
    fn check_without_a_crash(flaw: Flaw) {
        let disk = SimDisk::new(3, SimClock::new(0));
        check_log(&mut || opened(Some(flaw), disk.dir(DIR)).expect("the log opens"));
    }

    #[test]
    fn a_log_in_a_file_that_syncs_what_it_reports_passes_the_suite() {
        check_log_on_disk(&mut |dir| opened(None, dir));
    }

    #[test]
    fn the_rules_that_need_no_crash_pass_logs_that_lose_records_in_one() {
        check_without_a_crash(Flaw::NeverSyncs);
        check_without_a_crash(Flaw::NeverSyncsItsDirectory);
        check_without_a_crash(Flaw::SyncsABatchInTwoParts);
        check_without_a_crash(Flaw::OpensWithoutSyncing);
    }

    #[test]
    #[should_panic(expected = "records reported durable are still there after a power cut")]
    fn the_suite_fails_a_log_that_never_syncs() {
        check_log_on_disk(&mut |dir| opened(Some(Flaw::NeverSyncs), dir));
    }

    #[test]
    #[should_panic(expected = "records reported durable are still there after a power cut")]
    fn the_suite_fails_a_log_that_never_syncs_its_directory() {
        check_log_on_disk(&mut |dir| opened(Some(Flaw::NeverSyncsItsDirectory), dir));
    }

    #[test]
    #[should_panic(expected = "a reader does not see an append until it is reported durable")]
    fn the_suite_fails_a_log_that_shows_an_append_before_it_is_durable() {
        check_without_a_crash(Flaw::ShowsAnAppendEarly);
    }

    #[test]
    #[should_panic(expected = "after a power cut during an append")]
    fn the_suite_fails_a_log_that_makes_part_of_an_append_durable_before_the_rest() {
        check_log_on_disk(&mut |dir| opened(Some(Flaw::SyncsABatchInTwoParts), dir));
    }

    #[test]
    #[should_panic(expected = "what a log shows when it is opened survives a power cut")]
    fn the_suite_fails_a_log_that_shows_what_it_has_not_synced_when_it_is_opened() {
        check_log_on_disk(&mut |dir| opened(Some(Flaw::OpensWithoutSyncing), dir));
    }

    #[test]
    #[should_panic]
    fn the_suite_fails_a_log_that_takes_a_failed_read_at_open_for_the_end() {
        check_log_on_disk(&mut |dir| opened(Some(Flaw::TreatsFailedReadAsEnd), dir));
    }

    #[test]
    fn the_memory_log_passes_the_suite() {
        let log = MemLog::new();
        check_log(&mut || Box::new(log.reopen()));
    }

    #[test]
    fn the_memory_log_passes_the_suite_with_a_small_limit() {
        let log = MemLog::with_max_batch(8192);
        check_log(&mut || Box::new(log.reopen()));
    }

    #[test]
    fn held_appends_stay_in_flight_and_failed_ones_stop_the_handle() {
        let mut log = MemLog::new();
        log.hold(true);
        log.begin_append(&batch(1, 2)).unwrap();
        assert!(log.poll_append().is_none());
        assert_eq!(log.last(), Lsn::ZERO);
        log.hold(false);
        assert!(matches!(log.poll_append(), Some(Ok(Lsn(2)))));
        assert_eq!(log.appends(), 1);

        log.fail_next_appends(1);
        log.begin_append(&batch(3, 1)).unwrap();
        assert!(matches!(log.poll_append(), Some(Err(LogError::Io(_)))));
        assert!(matches!(
            log.begin_append(&batch(3, 1)),
            Err(LogError::Stopped)
        ));
        assert_eq!(log.last(), Lsn(2), "a failed append leaves nothing behind");

        let mut again = log.reopen();
        assert_eq!(again.last(), Lsn(2));
        again.begin_append(&batch(3, 1)).unwrap();
        assert!(matches!(again.poll_append(), Some(Ok(Lsn(3)))));
        assert_eq!(again.payloads().len(), 3);
    }
}
