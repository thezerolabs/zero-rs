//! A start whose log is damaged in the segment before the last, the one it
//! writes to. Where the snapshot the start reads covers that segment, the
//! start goes on from the snapshot and reports the damage; where none does,
//! the start is refused as before, with the error the log's open gives.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zero_rs_runtime::{Builder, DirStorage, Handle, Outcome, Runtime, RuntimeError};
use zr_core::{
    Committed, Log, LogError, Lsn, PartitionId, Projection, Sink, SinkError, Timestamp, ViewBatch,
    ViewStore,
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
        let file = dir.open(&name).unwrap();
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
    let runtime = started(disk, 0, false);
    let handle = runtime.handle();
    let mut at = 0;
    let mut last = 0;
    while headed(disk).len() < 3 {
        at += 1;
        last = deposit(&handle, &format!("account-{}", at % 7));
        assert!(at < 100_000, "the log never reached three segments");
    }
    runtime.shutdown();
    let segments = headed(disk);
    (last, segments[segments.len() - 1].1)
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
