//! An in-memory log, and the conformance suite for the log interface.
//!
//! [`MemLog`] keeps its records in memory and is durable only in the sense
//! that it outlives a handle: every clone and every [`MemLog::reopen`] is a
//! handle on the same records. It can hold an append in flight for as long
//! as a test likes and can fail one on demand, which is what makes it useful
//! for testing code that sits on a log.
//!
//! [`check_log`] takes a function that opens the log under test and panics
//! with a message naming the rule that was broken.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};

use zr_core::{Log, LogError, LogReader, Lsn, Records};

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

/// Polls until the append in flight completes. Panics if it never does.
fn finish(log: &mut dyn Log, rule: &str) -> Result<Lsn, LogError> {
    for _ in 0..200_000 {
        if let Some(outcome) = log.poll_append() {
            return outcome;
        }
        std::thread::sleep(std::time::Duration::from_micros(50));
    }
    panic!("{rule}: an append never completed");
}

fn append(log: &mut dyn Log, model: &mut Model, count: u64, rule: &str) {
    let records = model.next(count);
    if let Err(e) = log.begin_append(&records) {
        panic!("{rule}: an append of {count} records was turned down: {e}");
    }
    match finish(log, rule) {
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

/// Runs the conformance suite for [`Log`] against the log `open` returns.
///
/// Every call to `open` must open the same log again, as a restart would.
/// The suite drops the instance it holds before it asks for the next one,
/// and expects the log to be empty when it starts.
pub fn check_log(open: &mut dyn FnMut() -> Box<dyn Log>) {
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
    append(log.as_mut(), &mut model, 1, rule);
    append(log.as_mut(), &mut model, 5, rule);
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
    match finish(log.as_mut(), rule) {
        Ok(lsn) => assert_eq!(lsn, Lsn(8), "{rule}: the first append is not disturbed"),
        Err(e) => panic!("{rule}: the first append failed: {e}"),
    }

    let rule = "an append of no records changes nothing and reports the last position";
    log.begin_append(&Records::new())
        .unwrap_or_else(|e| panic!("{rule}: {e}"));
    match finish(log.as_mut(), rule) {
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
        match finish(log.as_mut(), rule) {
            Ok(lsn) => assert_eq!(lsn, Lsn(9), "{rule}"),
            Err(e) => panic!("{rule}: a batch at the limit failed: {e}"),
        }
    }
    append(log.as_mut(), &mut model, 3, rule);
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

    let rule = "a reader does not see an append until it is durable";
    log.begin_append(&model.next(4))
        .unwrap_or_else(|e| panic!("{rule}: {e}"));
    // Whether or not the write has landed, the reader must never be past
    // what the writer is about to report.
    assert!(reader.last() <= Lsn(model.last()), "{rule}");
    let (next, _) = read(reader.as_mut(), end + 1, 100, rule);
    assert!(next <= Lsn(model.last() + 1), "{rule}");
    match finish(log.as_mut(), rule) {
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
        "appends carry on after a log is opened again",
    );

    let rule = "releasing keeps every record from the position given";
    // Enough records that a log made of segments has whole ones to drop.
    while model.last() < 400 {
        append(log.as_mut(), &mut model, 20, rule);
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
    append(log.as_mut(), &mut model, 1, rule);

    let rule = "a reader can release too";
    let mut reader = log.reader().unwrap_or_else(|e| panic!("{rule}: {e}"));
    reader
        .release_before(Lsn(last))
        .unwrap_or_else(|e| panic!("{rule}: {e}"));
    assert!(log.first() <= Lsn(last), "{rule}");
    model.expect(&collect(log.as_mut(), Lsn(last), rule), last, rule);
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use zr_base::crc32c;
    use zr_io::{Dir, Faults, File, SimClock, SimDisk};

    use super::*;

    /// The one file of a [`Flawed`] log.
    const FILE: &str = "records";
    /// The bytes before each payload: its position, its length and the
    /// checksum of the three together.
    const HEADER: usize = 16;

    /// The records of the file of a [`Flawed`] log, as far as they are whole
    /// and in order, and the offset after the last of them.
    fn whole_records(bytes: &[u8]) -> (Vec<&[u8]>, usize) {
        let mut records = Vec::new();
        let mut at = 0;
        while bytes.len() - at >= HEADER {
            let lsn = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
            let len = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().expect("4 bytes"));
            let sum = u32::from_le_bytes(bytes[at + 12..at + 16].try_into().expect("4 bytes"));
            let end = at + HEADER + len as usize;
            if lsn != records.len() as u64 + 1 || end > bytes.len() {
                break;
            }
            let payload = &bytes[at + HEADER..end];
            if sum != checksum(lsn, payload) {
                break;
            }
            records.push(payload);
            at = end;
        }
        (records, at)
    }

    fn checksum(lsn: u64, payload: &[u8]) -> u32 {
        let mut covered = Vec::with_capacity(12 + payload.len());
        covered.extend_from_slice(&lsn.to_le_bytes());
        covered.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        covered.extend_from_slice(payload);
        crc32c(&covered)
    }

    fn content(file: &dyn File) -> Vec<u8> {
        let mut bytes = vec![0; file.len().expect("the length of the file") as usize];
        let n = file.read_at(0, &mut bytes).expect("reading the file");
        bytes.truncate(n);
        bytes
    }

    /// The one thing a [`Flawed`] log gets wrong.
    #[derive(Copy, Clone, PartialEq, Eq, Debug)]
    enum Flaw {
        /// It never syncs: an append is reported durable as soon as its
        /// write has reached the cache.
        NeverSyncs,
        /// It syncs its file after every write, but never its directory, so
        /// nothing says that the file's name outlives a crash.
        NeverSyncsItsDirectory,
        /// It syncs as it should, but it shows an append, to its readers
        /// and in its own last position, as soon as the append has begun.
        ShowsAnAppendEarly,
    }

    /// A log that does everything a log should but one thing, its [`Flaw`].
    /// Each record goes into one file with its position, its length and a
    /// checksum, in one write for a batch. Opening it cuts off whatever does
    /// not read back whole.
    struct Flawed {
        flaw: Flaw,
        dir: Arc<dyn Dir>,
        file: Box<dyn File>,
        /// Where the next batch is written.
        end: u64,
        last: Arc<AtomicU64>,
        /// The records and the bytes of the batch in flight.
        flying: Option<(u64, u64)>,
    }

    impl Flawed {
        fn open(flaw: Flaw, dir: Arc<dyn Dir>) -> Flawed {
            let mut file = if dir.exists(FILE).expect("looking for the file") {
                dir.open(FILE).expect("opening the file")
            } else {
                let file = dir.create(FILE).expect("creating the file");
                if flaw == Flaw::ShowsAnAppendEarly {
                    dir.sync().expect("syncing the directory");
                }
                file
            };
            let bytes = content(file.as_ref());
            let (records, end) = whole_records(&bytes);
            let last = records.len() as u64;
            file.set_len(end as u64).expect("cutting off the tail");
            if flaw != Flaw::NeverSyncs {
                file.sync().expect("syncing the file");
            }
            Flawed {
                flaw,
                dir,
                file,
                end: end as u64,
                last: Arc::new(AtomicU64::new(last)),
                flying: None,
            }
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
        let bytes = content(file.as_ref());
        let (records, _) = whole_records(&bytes);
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

    impl Log for Flawed {
        fn last(&self) -> Lsn {
            Lsn(self.last.load(Ordering::Acquire))
        }

        fn first(&self) -> Lsn {
            Lsn(1)
        }

        fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
            if self.flying.is_some() {
                return Err(LogError::Busy);
            }
            let mut bytes = Vec::new();
            let mut lsn = self.last().0;
            for payload in records.iter() {
                lsn += 1;
                bytes.extend_from_slice(&lsn.to_le_bytes());
                bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                bytes.extend_from_slice(&checksum(lsn, payload).to_le_bytes());
                bytes.extend_from_slice(payload);
            }
            self.file.write_at(self.end, &bytes).map_err(LogError::Io)?;
            self.flying = Some((records.len() as u64, bytes.len() as u64));
            if self.flaw == Flaw::ShowsAnAppendEarly {
                self.last.fetch_add(records.len() as u64, Ordering::AcqRel);
            }
            Ok(())
        }

        fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
            let (records, bytes) = self.flying.take()?;
            self.end += bytes;
            if self.flaw != Flaw::NeverSyncs
                && let Err(e) = self.file.sync()
            {
                return Some(Err(LogError::Io(e)));
            }
            if self.flaw != Flaw::ShowsAnAppendEarly {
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
            Ok(Box::new(FlawedReader {
                dir: self.dir.clone(),
                last: self.last.clone(),
            }))
        }
    }

    struct FlawedReader {
        dir: Arc<dyn Dir>,
        last: Arc<AtomicU64>,
    }

    impl LogReader for FlawedReader {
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

    /// A disk on which nothing that was not synced survives a crash.
    fn harsh_disk(seed: u64) -> SimDisk {
        let disk = SimDisk::new(seed, SimClock::new(0));
        disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        });
        disk
    }

    #[test]
    fn a_log_that_never_syncs_passes_the_suite_and_loses_everything_in_a_crash() {
        let disk = harsh_disk(3);
        let open = || Flawed::open(Flaw::NeverSyncs, disk.dir("log"));
        check_log(&mut || Box::new(open()));
        let reported = open().last();
        assert!(
            reported >= Lsn(400),
            "the suite was told that {reported} records are durable"
        );
        disk.crash();
        assert_eq!(
            open().last(),
            Lsn::ZERO,
            "none of them is left after a crash"
        );
    }

    #[test]
    fn a_log_that_never_syncs_its_directory_passes_the_suite() {
        let disk = harsh_disk(4);
        let open = || Flawed::open(Flaw::NeverSyncsItsDirectory, disk.dir("log"));
        check_log(&mut || Box::new(open()));
        assert_eq!(disk.stats().dir_syncs, 0);
        assert!(
            disk.durable_names("log").is_empty(),
            "the file's name is not durable, so a crash may take the file with it"
        );
    }

    #[test]
    fn a_log_that_shows_an_append_before_it_is_durable_passes_the_suite() {
        let disk = harsh_disk(5);
        let open = || Flawed::open(Flaw::ShowsAnAppendEarly, disk.dir("log"));
        check_log(&mut || Box::new(open()));
        // What the suite could not see: a reader is ahead of what the writer
        // has reported for as long as the append is in flight.
        let mut log = open();
        let reported = log.last();
        let reader = log.reader().unwrap();
        log.begin_append(&batch(1, 3)).unwrap();
        assert_eq!(reader.last(), Lsn(reported.0 + 3));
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
