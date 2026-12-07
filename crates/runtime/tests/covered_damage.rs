//! A start whose log is damaged in the segment before the last, the one it
//! writes to. Where the snapshot the start reads covers that segment, the
//! start goes on from the snapshot and reports the damage; where none does,
//! the start is refused as before, with the error the log's open gives.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zero_rs_runtime::{Builder, DirStorage, Handle, Outcome, Runtime, RuntimeError, Subscription};
use zr_core::{
    Committed, Log, LogError, Lsn, PartitionId, Position, Projection, RefusalCode, Sink, SinkError,
    Timestamp, ViewBatch, ViewStore,
};
use zr_io::{Faults, SimClock, SimDisk};
use zr_store::MemViewStore;
use zr_testkit::ledger::{Command, Fact, Ledger};
use zr_wal::{Wal, WalConfig};

/// The longest a test waits for what should come much sooner.
const LONG: Duration = Duration::from_secs(20);
/// The bytes of a segment's header, before its first batch.
const SEG_HEADER: u64 = 64;
/// Small segments, so that a few dozen commands fill several.
const SEGMENT: u64 = 64 << 10;
/// Where partition 0 keeps its log and its snapshots.
const LOG: &str = "node/p0000/log";
const SNAP: &str = "node/p0000/snap";
/// Snapshots every this many records, at a start that is to take none.
const NONE_DUE: u64 = 1_000_000;
/// Snapshots every this many records, at a start that is to take them soon.
const SOON: u64 = 8;

fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

/// Starts partition 0 on `disk`, taking a snapshot every `every` records,
/// with the scrub on at a short interval or off.
fn start(disk: &SimDisk, every: u64, scrub: bool) -> Result<Runtime<Ledger>, RuntimeError> {
    builder(disk, every, scrub).start()
}

fn builder(disk: &SimDisk, every: u64, scrub: bool) -> Builder<Ledger> {
    Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(disk.dir("node")).segment_size(SEGMENT))
        .configure(move |cfg| {
            cfg.snapshot_every = every;
            // A snapshot at shutdown would let go of the segments the
            // tests damage.
            cfg.snapshot_on_shutdown = false;
            if scrub {
                cfg.scrub_interval = Duration::from_millis(100);
                cfg.scrub_rate = 1 << 30;
            } else {
                cfg.scrub_rate = 0;
            }
        })
}

fn started(disk: &SimDisk, every: u64, scrub: bool) -> Runtime<Ledger> {
    match start(disk, every, scrub) {
        Ok(runtime) => runtime,
        Err(e) => panic!("the start was refused: {e:?}"),
    }
}

/// The position of the deposit's record.
fn deposit(handle: &Handle<Ledger>, key: &str) -> u64 {
    match handle.command(key.to_string(), Command::Deposit(1)).wait() {
        Outcome::Accepted { position, .. } => position.lsn.0,
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    }
}

/// The segments of partition 0's log that have a header, oldest first, each
/// with the first position its header names. A segment prepared ahead of
/// the one being written has none yet.
fn headed(disk: &SimDisk) -> Vec<(String, u64)> {
    let dir = disk.dir(LOG);
    let mut names: Vec<String> = dir
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".seg"))
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let file = match dir.open(&name) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => panic!("failed to open log segment {name}: {e}"),
        };
        let mut head = [0u8; 24];
        let mut got = 0;
        while got < head.len() {
            let n = file.read_at(got as u64, &mut head[got..]).unwrap();
            if n == 0 {
                break;
            }
            got += n;
        }
        if got == head.len() && head.iter().any(|b| *b != 0) {
            out.push((name, u64::from_le_bytes(head[16..24].try_into().unwrap())));
        }
    }
    out
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(start.elapsed() < LONG, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Writes a log of three segments with a header, closed in order, with no
/// snapshot and nothing released. Returns the position of its last record
/// and the first position of its last segment.
fn written(disk: &SimDisk) -> (u64, u64) {
    let (last, last_first, _) = written_in(disk, 1);
    (last, last_first)
}

/// Writes as [`written`] does, sending `burst` commands at a time and only
/// then waiting for them, so that with more than one the log holds batches
/// of more than one record. Returns as `written` does, and the key and the
/// position of each deposit's record as well.
fn written_in(disk: &SimDisk, burst: u64) -> (u64, u64, Vec<(String, u64)>) {
    let runtime = started(disk, 0, false);
    let handle = runtime.handle();
    let mut at = 0;
    let mut last = 0;
    let mut deposits = Vec::new();
    while headed(disk).len() < 3 {
        let calls: Vec<_> = (0..burst)
            .map(|_| {
                at += 1;
                let key = format!("account-{}", at % 7);
                (key.clone(), handle.command(key, Command::Deposit(1)))
            })
            .collect();
        for (key, call) in calls {
            match call.wait() {
                Outcome::Accepted { position, .. } => {
                    last = last.max(position.lsn.0);
                    deposits.push((key, position.lsn.0));
                }
                other => panic!("expected the deposit to be accepted, got {other:?}"),
            }
        }
        assert!(at < 100_000, "the log never reached three segments");
    }
    runtime.shutdown();
    let segments = headed(disk);
    (last, segments[segments.len() - 1].1, deposits)
}

/// Starts once more, with snapshots every `at` records, so that a single
/// snapshot is taken, at `at`, and nothing is released; waits for it.
fn snapshot_at(disk: &SimDisk, at: u64, last: u64) {
    // A second would fall due at twice `at`, past the end of the log.
    assert!(at > 0 && at <= last && at * 2 > last, "{at} of {last}");
    let runtime = started(disk, at, false);
    let name = format!("snap-{at:020}.snap");
    wait_for("the snapshot", || {
        disk.dir(SNAP).list().unwrap().contains(&name)
    });
    runtime.shutdown();
    let snaps: Vec<String> = disk
        .dir(SNAP)
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".snap"))
        .collect();
    assert_eq!(snaps, vec![name]);
}

/// Flips a bit in the header of the first batch of the segment before the
/// last. Returns the segment's file name.
fn damage_before_last(disk: &SimDisk) -> String {
    let segments = headed(disk);
    assert!(segments.len() >= 3, "{segments:?}");
    let name = segments[segments.len() - 2].0.clone();
    assert!(disk.corrupt(LOG, &name, SEG_HEADER + 9, 0x01));
    name
}

/// Every file of partition 0's log, by name, with its bytes.
fn files(disk: &SimDisk) -> Vec<(String, Vec<u8>)> {
    let mut names = disk.dir(LOG).list().unwrap();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let bytes = disk.read_file(LOG, &name).unwrap();
            (name, bytes)
        })
        .collect()
}

/// The error the log's own open gives, which changes nothing on disk.
fn refusal_of_the_open(disk: &SimDisk) -> (Lsn, String) {
    let opened = Wal::open(
        disk.dir(LOG),
        WalConfig {
            segment_size: SEGMENT,
            ..WalConfig::default()
        },
    );
    match opened {
        Err(LogError::Corrupt { lsn, detail }) => (lsn, detail),
        Err(other) => panic!("expected damage, got {other:?}"),
        Ok(_) => panic!("the damaged log opened"),
    }
}

/// Asserts that the start is refused with the error the log's own open
/// gives, and that what the refused start wrote is all that open would
/// write: after it, that open finds the same damage and writes nothing.
fn assert_refused_as_the_open_is(disk: &SimDisk, every: u64) {
    let (lsn, detail) = match start(disk, every, false) {
        Err(RuntimeError::Log {
            partition: 0,
            error: LogError::Corrupt { lsn, detail },
        }) => (lsn, detail),
        Err(other) => panic!("refused with another error: {other:?}"),
        Ok(_) => panic!("a start that no snapshot covers went on"),
    };
    assert!(
        detail.starts_with("batch header fails its checksum"),
        "{detail}"
    );
    let left = files(disk);
    assert_eq!(refusal_of_the_open(disk), (lsn, detail));
    assert!(files(disk) == left, "the open wrote after a refused start");
    // A start refused again refuses the same way.
    assert!(matches!(
        start(disk, every, false),
        Err(RuntimeError::Log {
            partition: 0,
            error: LogError::Corrupt { .. }
        })
    ));
    assert!(files(disk) == left, "a second refused start wrote");
}

#[test]
fn damage_before_the_last_segment_that_a_snapshot_covers_is_reported_and_the_start_goes_on() {
    let disk = disk();
    let (last, last_first) = written(&disk);
    // The least snapshot that covers the segment before the last: it holds
    // every record up to the last segment's first.
    snapshot_at(&disk, last_first - 1, last);
    let damaged = damage_before_last(&disk);
    // The log's own open still refuses it.
    refusal_of_the_open(&disk);
    // The scrub is off: what is reported, the start reported.
    let runtime = started(&disk, NONE_DUE, false);
    let handle = runtime.handle();
    let health = handle.health();
    assert!(!health.is_ok(), "{health:?}");
    assert_eq!(health.log_damage.len(), 1, "{health:?}");
    let (partition, damage) = &health.log_damage[0];
    assert_eq!(*partition, 0);
    assert_eq!(damage.unit, damaged);
    assert_eq!(damage.offset, SEG_HEADER);
    assert_eq!(damage.why, "batch header fails its checksum");
    assert_eq!(handle.stats_snapshot(0).unwrap().scrub_damage, 1);
    // It went on from the snapshot, through the last segment, to the end
    // of the log (the engine opens nowhere short of it), and takes commands
    // after it.
    assert!(deposit(&handle, "after") > last);
    runtime.shutdown();
    // Every start reports it while the segment is there.
    let runtime = started(&disk, NONE_DUE, false);
    assert_eq!(runtime.handle().health().log_damage.len(), 1);
    runtime.shutdown();
}

#[test]
fn damage_a_start_reported_is_counted_once_however_many_passes_of_the_scrub_follow() {
    let disk = disk();
    let (last, last_first) = written(&disk);
    snapshot_at(&disk, last_first - 1, last);
    let damaged = damage_before_last(&disk);
    let runtime = started(&disk, NONE_DUE, true);
    let handle = runtime.handle();
    wait_for("three passes of the scrub", || {
        handle.stats_snapshot(0).unwrap().scrub_passes >= 3
    });
    let stats = handle.stats_snapshot(0).unwrap();
    assert_eq!(stats.scrub_damage, 1);
    let health = handle.health();
    assert_eq!(health.log_damage.len(), 1, "{health:?}");
    assert_eq!(health.log_damage[0].1.unit, damaged);
    runtime.shutdown();
}

#[test]
fn damage_the_start_reported_is_reported_no_more_once_a_later_snapshot_lets_its_segment_go() {
    let disk = disk();
    let (last, last_first) = written(&disk);
    snapshot_at(&disk, last_first - 1, last);
    let damaged = damage_before_last(&disk);
    // The first snapshot this start takes keeps the log from the one it
    // started from, which covers the damaged segment: the segment goes.
    let runtime = started(&disk, SOON, false);
    let handle = runtime.handle();
    assert_eq!(handle.health().log_damage.len(), 1);
    let mut at = 0;
    wait_for("the damaged segment to be let go", || {
        at += 1;
        deposit(&handle, &format!("account-{}", at % 7));
        !headed(&disk).iter().any(|(name, _)| *name == damaged)
    });
    runtime.shutdown();
    // The log's own open takes the log again.
    let opened = Wal::open(
        disk.dir(LOG),
        WalConfig {
            segment_size: SEGMENT,
            ..WalConfig::default()
        },
    );
    match opened {
        Ok(mut wal) => assert!(wal.close().is_ok()),
        Err(e) => panic!("the log's own open still refuses it: {e:?}"),
    }
    // The next start reports nothing, nor does its scrub.
    let runtime = started(&disk, NONE_DUE, true);
    let handle = runtime.handle();
    wait_for("two passes of the scrub", || {
        handle.stats_snapshot(0).unwrap().scrub_passes >= 2
    });
    let health = handle.health();
    assert!(health.log_damage.is_empty(), "{health:?}");
    assert_eq!(handle.stats_snapshot(0).unwrap().scrub_damage, 0);
    assert!(health.is_ok(), "{health:?}");
    runtime.shutdown();
}

#[test]
fn a_start_with_the_segment_before_the_last_damaged_and_no_snapshot_is_refused_as_before() {
    let disk = disk();
    written(&disk);
    damage_before_last(&disk);
    assert_refused_as_the_open_is(&disk, NONE_DUE);
}

#[test]
fn a_start_from_a_snapshot_one_record_short_of_the_last_segment_is_refused_as_before() {
    let disk = disk();
    let (last, last_first) = written(&disk);
    // It holds every record of the segment before the last but its last:
    // the start would have to read that segment.
    snapshot_at(&disk, last_first - 2, last);
    damage_before_last(&disk);
    assert_refused_as_the_open_is(&disk, NONE_DUE);
}

/// The first position of segment `name`.
fn first_of(disk: &SimDisk, name: &str) -> u64 {
    headed(disk)
        .into_iter()
        .find(|(segment, _)| segment == name)
        .unwrap()
        .1
}

/// What health says of follower `name` of partition 0: the error its last
/// step met, if it failed.
fn said(handle: &Handle<Ledger>, name: &str) -> Option<String> {
    handle
        .health()
        .followers
        .into_iter()
        .find(|(partition, follower, _)| *partition == 0 && follower == name)
        .map(|(_, _, error)| error)
}

/// A sink that keeps the positions it is given, and says it has got as far
/// as the last of them.
struct Kept(Arc<Mutex<Vec<u64>>>);

impl Sink for Kept {
    fn name(&self) -> &str {
        "kept"
    }

    fn position(&mut self, _: PartitionId) -> Result<Lsn, SinkError> {
        Ok(Lsn(self.0.lock().unwrap().last().copied().unwrap_or(0)))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        self.0.lock().unwrap().extend(batch.iter().map(|c| c.lsn.0));
        Ok(())
    }
}

#[test]
fn a_sink_that_reaches_into_the_reported_segment_is_given_the_damage_as_an_error_and_nothing_past_it()
 {
    let disk = disk();
    let (last, last_first) = written(&disk);
    snapshot_at(&disk, last_first - 1, last);
    let damaged = damage_before_last(&disk);
    let damaged_first = first_of(&disk, &damaged);
    let delivered = Arc::new(Mutex::new(Vec::new()));
    let kept = delivered.clone();
    // The sink has got nowhere: it needs the log from its first record.
    let runtime = match builder(&disk, NONE_DUE, false)
        .sink(move |_| Box::new(Kept(kept.clone())))
        .start()
    {
        Ok(runtime) => runtime,
        Err(e) => panic!("the start was refused: {e:?}"),
    };
    let handle = runtime.handle();
    assert_eq!(handle.health().log_damage.len(), 1);
    // What health says of the sink: the log's error, which names where in
    // the log the damage is.
    let stopped = format!("log corrupt at {damaged_first}: batch header fails its checksum");
    wait_for("the sink to meet the damage", || {
        said(&handle, "kept").is_some()
    });
    assert_eq!(said(&handle, "kept"), Some(stopped.clone()));
    // Commands after the start are not given to it either: it is tried
    // again from where it got to, and meets the damage again.
    let after = deposit(&handle, "after");
    assert!(after > last);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(said(&handle, "kept"), Some(stopped));
    // It was given every record before the damage, once each and in
    // order, and none past it.
    let seen = delivered.lock().unwrap().clone();
    assert_eq!(seen, (1..damaged_first).collect::<Vec<u64>>());
    runtime.shutdown();
}

/// Puts the position of every record with a fact into its view, as the key.
struct Positions;

impl Projection<Ledger> for Positions {
    fn name(&self) -> &str {
        "positions"
    }

    fn project(&mut self, lsn: Lsn, _: Timestamp, _: &[u8], _: &Fact, out: &mut ViewBatch) {
        out.put(lsn.0.to_be_bytes().to_vec(), Vec::new());
    }
}

#[test]
fn a_view_that_reaches_into_the_reported_segment_takes_every_record_before_the_damage() {
    let disk = disk();
    let (last, last_first) = written(&disk);
    snapshot_at(&disk, last_first - 1, last);
    let damaged = damage_before_last(&disk);
    let damaged_first = first_of(&disk, &damaged);
    // The view has got nowhere: it needs the log from its first record.
    let runtime = match builder(&disk, NONE_DUE, false)
        .view(|_| {
            Ok((
                Box::new(Positions) as Box<dyn Projection<Ledger>>,
                Box::new(MemViewStore::new()) as Box<dyn ViewStore>,
            ))
        })
        .start()
    {
        Ok(runtime) => runtime,
        Err(e) => panic!("the start was refused: {e:?}"),
    };
    let handle = runtime.handle();
    let view = handle.view("positions").expect("the view is there");
    let stopped = format!("log corrupt at {damaged_first}: batch header fails its checksum");
    wait_for("the view to meet the damage", || {
        said(&handle, "positions").is_some()
    });
    assert_eq!(said(&handle, "positions"), Some(stopped.clone()));
    // It took every record before the damage, and stopped there.
    let held = || {
        let mut held = Vec::new();
        view.scan(0, b"", |key, _| {
            held.push(u64::from_be_bytes(key.try_into().unwrap()));
            true
        })
        .unwrap();
        held
    };
    let before: Vec<u64> = (1..damaged_first).collect();
    assert_eq!(view.checkpoint(0).unwrap(), Lsn(damaged_first - 1));
    assert_eq!(held(), before);
    // Commands after the start are not taken either.
    let after = deposit(&handle, "after");
    assert!(after > last);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(said(&handle, "positions"), Some(stopped));
    assert_eq!(view.checkpoint(0).unwrap(), Lsn(damaged_first - 1));
    assert_eq!(held(), before);
    runtime.shutdown();
}

/// The batches of segment `name`, in order: the position of the first
/// record of each, and how many records it holds.
fn batches_of(disk: &SimDisk, name: &str) -> Vec<(u64, u32)> {
    let bytes = disk.read_file(LOG, name).unwrap();
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let mut batches = Vec::new();
    let mut at = SEG_HEADER as usize;
    while at + 48 <= bytes.len() && bytes[at..at + 4] == *b"ZRB3" {
        let first = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap());
        batches.push((first, u32_at(at + 4)));
        // The header, the body, and the padding, whose length is the high
        // half of the four bytes at 40.
        at += 48 + u32_at(at + 32) as usize + (u32_at(at + 40) >> 16) as usize;
    }
    batches
}

/// Where a segment that says it starts inside a batch of the one before it
/// was made to: what [`overlapped`] returns.
struct Overlap {
    /// The position of the first record of the batch it starts inside.
    batch: u64,
    /// The position it says it starts at: the batch's second record.
    at: u64,
    /// The error a read that reaches the batch stops with.
    error: String,
}

/// Rewrites the header of the segment before the last, with a checksum that
/// passes, to say that it starts at the second record of the first batch of
/// more than one record in the segment before it, past that segment's
/// first. That batch runs past where the next segment starts.
fn overlapped(disk: &SimDisk) -> Overlap {
    let segments = headed(disk);
    assert!(segments.len() >= 3, "{segments:?}");
    let earlier = segments[segments.len() - 3].0.clone();
    let later = segments[segments.len() - 2].0.clone();
    let earlier_first = segments[segments.len() - 3].1;
    let (batch, _) = batches_of(disk, &earlier)
        .into_iter()
        .find(|&(first, count)| first > earlier_first && count >= 2)
        .expect("a batch of more than one record");
    let at = batch + 1;
    let bytes = disk.read_file(LOG, &later).unwrap();
    let mut header = bytes[..SEG_HEADER as usize].to_vec();
    header[16..24].copy_from_slice(&at.to_le_bytes());
    let crc = zr_base::crc32c(&header[..60]);
    header[60..64].copy_from_slice(&crc.to_le_bytes());
    for (i, byte) in header.iter().enumerate() {
        let mask = bytes[i] ^ byte;
        if mask != 0 {
            assert!(disk.corrupt(LOG, &later, i as u64, mask));
        }
    }
    let seq = |name: &str| name.trim_end_matches(".seg").parse::<u64>().unwrap();
    let error = format!(
        "log corrupt at {at}: segment {} runs past position {at}, where segment {} starts",
        seq(&earlier),
        seq(&later)
    );
    Overlap { batch, at, error }
}

#[test]
fn a_sink_is_given_nothing_of_a_batch_that_runs_past_where_the_next_segment_starts() {
    let disk = disk();
    let (last, last_first, _) = written_in(&disk, 32);
    snapshot_at(&disk, last_first - 1, last);
    let overlap = overlapped(&disk);
    let delivered = Arc::new(Mutex::new(Vec::new()));
    let kept = delivered.clone();
    let runtime = match builder(&disk, NONE_DUE, false)
        .sink(move |_| Box::new(Kept(kept.clone())))
        .start()
    {
        Ok(runtime) => runtime,
        Err(e) => panic!("the start was refused: {e:?}"),
    };
    let handle = runtime.handle();
    // The start reports the segment that starts inside the batch: its first
    // batch is not where its header says it starts.
    assert_eq!(handle.health().log_damage.len(), 1);
    wait_for("the sink to meet the overlap", || {
        said(&handle, "kept").is_some()
    });
    assert_eq!(said(&handle, "kept"), Some(overlap.error.clone()));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(said(&handle, "kept"), Some(overlap.error.clone()));
    // Every record before the batch, once each and in order, and nothing
    // of the batch: not even its first record, which is below the overlap.
    let seen = delivered.lock().unwrap().clone();
    assert!(overlap.at > overlap.batch);
    assert_eq!(seen, (1..overlap.batch).collect::<Vec<u64>>());
    runtime.shutdown();
}

#[test]
fn a_view_takes_nothing_of_a_batch_that_runs_past_where_the_next_segment_starts() {
    let disk = disk();
    let (last, last_first, _) = written_in(&disk, 32);
    snapshot_at(&disk, last_first - 1, last);
    let overlap = overlapped(&disk);
    let runtime = match builder(&disk, NONE_DUE, false)
        .view(|_| {
            Ok((
                Box::new(Positions) as Box<dyn Projection<Ledger>>,
                Box::new(MemViewStore::new()) as Box<dyn ViewStore>,
            ))
        })
        .start()
    {
        Ok(runtime) => runtime,
        Err(e) => panic!("the start was refused: {e:?}"),
    };
    let handle = runtime.handle();
    let view = handle.view("positions").expect("the view is there");
    wait_for("the view to meet the overlap", || {
        said(&handle, "positions").is_some()
    });
    assert_eq!(said(&handle, "positions"), Some(overlap.error.clone()));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(said(&handle, "positions"), Some(overlap.error.clone()));
    let mut held = Vec::new();
    view.scan(0, b"", |key, _| {
        held.push(u64::from_be_bytes(key.try_into().unwrap()));
        true
    })
    .unwrap();
    assert_eq!(view.checkpoint(0).unwrap(), Lsn(overlap.batch - 1));
    assert_eq!(held, (1..overlap.batch).collect::<Vec<u64>>());
    runtime.shutdown();
}

/// Reads `subscription` to its end: the positions of the items it was
/// handed, in order, and how it ended.
fn to_its_end(subscription: &mut Subscription<Ledger>) -> (Vec<u64>, Outcome<Ledger>) {
    let mut items = Vec::new();
    loop {
        match subscription.recv_timeout(LONG) {
            Ok(Some(Outcome::Push { place, .. })) => items.push(place.lsn().0),
            Ok(Some(end)) => {
                assert!(matches!(subscription.recv_timeout(LONG), Ok(None)));
                return (items, end);
            }
            other => panic!("the subscription neither went on nor ended: {other:?}"),
        }
    }
}

#[test]
fn a_resume_from_before_damage_in_the_log_ends_at_the_damage_each_time_and_health_says_so() {
    let disk = disk();
    let (last, last_first, deposits) = written_in(&disk, 1);
    snapshot_at(&disk, last_first - 1, last);
    let damaged = damage_before_last(&disk);
    let damaged_first = first_of(&disk, &damaged);
    let runtime = started(&disk, NONE_DUE, false);
    let handle = runtime.handle();
    let at = |lsn: u64| Position {
        partition: 0,
        lsn: Lsn(lsn),
    };
    let ended_by_damage = |end: &Outcome<Ledger>| {
        matches!(
            end,
            Outcome::Ended { key, refusal }
                if &key[..] == b"account-1"
                    && refusal.code == RefusalCode::Damaged
                    && refusal.boundary == Some(Lsn(damaged_first))
        )
    };
    let before: Vec<u64> = deposits
        .iter()
        .filter(|(key, lsn)| key == "account-1" && *lsn < damaged_first)
        .map(|(_, lsn)| *lsn)
        .collect();
    assert!(!before.is_empty());

    let mut subscription = handle.subscribe_after("account-1", at(0));
    assert!(matches!(
        subscription.recv_timeout(LONG),
        Ok(Some(Outcome::Subscribed { mark })) if mark.position() == at(0)
    ));
    let (items, end) = to_its_end(&mut subscription);
    // Every item before the damage, once each and in order, then the end,
    // which says where the damage is and not that the history was let go.
    assert_eq!(items, before);
    assert!(ended_by_damage(&end), "{end:?}");
    let stopped = format!("log corrupt at {damaged_first}: batch header fails its checksum");
    assert_eq!(said(&handle, "catch-up"), Some(stopped.clone()));

    // Resumed after the last item it was handed, it meets the same damage,
    // each time, and nothing else.
    let after = *before.last().unwrap();
    for _ in 0..3 {
        let mut again = handle.subscribe_after("account-1", at(after));
        assert!(matches!(
            again.recv_timeout(LONG),
            Ok(Some(Outcome::Subscribed { mark })) if mark.position() == at(after)
        ));
        let (items, end) = to_its_end(&mut again);
        assert_eq!(items, Vec::<u64>::new());
        assert!(ended_by_damage(&end), "{end:?}");
        assert_eq!(said(&handle, "catch-up"), Some(stopped.clone()));
    }
    runtime.shutdown();
}

#[test]
fn the_note_of_damage_a_catch_up_met_goes_once_a_later_snapshot_lets_its_segment_go() {
    let disk = disk();
    let (last, last_first, _) = written_in(&disk, 1);
    snapshot_at(&disk, last_first - 1, last);
    let damaged = damage_before_last(&disk);
    let damaged_first = first_of(&disk, &damaged);
    // Nothing of the log goes before the first snapshot this start takes,
    // and none falls due before the deposits below.
    let runtime = started(&disk, SOON, false);
    let handle = runtime.handle();
    let mut subscription = handle.subscribe_after("account-1", Position::default());
    assert!(matches!(
        subscription.recv_timeout(LONG),
        Ok(Some(Outcome::Subscribed { .. }))
    ));
    let (_, end) = to_its_end(&mut subscription);
    assert!(
        matches!(
            &end,
            Outcome::Ended { refusal, .. }
                if refusal.code == RefusalCode::Damaged
                    && refusal.boundary == Some(Lsn(damaged_first))
        ),
        "{end:?}"
    );
    assert!(said(&handle, "catch-up").is_some());

    // The first snapshot this start takes keeps the log from the one it
    // started from, which covers the damaged segment: the segment goes,
    // and with it the note.
    let mut at = 0;
    wait_for("the damaged segment to be let go", || {
        at += 1;
        deposit(&handle, &format!("account-{}", at % 7));
        !headed(&disk).iter().any(|(name, _)| *name == damaged)
    });
    wait_for("the note of the damage to go", || {
        said(&handle, "catch-up").is_none()
    });
    let health = handle.health();
    assert!(health.followers.is_empty(), "{health:?}");
    // What the start reported of the same damage stays until the next
    // start, as before.
    assert_eq!(health.log_damage.len(), 1, "{health:?}");
    runtime.shutdown();
}
