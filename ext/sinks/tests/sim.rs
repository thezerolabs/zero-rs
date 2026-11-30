//! The file sink on the simulated disk, which loses or tears at a crash
//! what was not synced, forgets directory changes that were not synced,
//! and fails writes and syncs.
//!
//! A follower here does what the engine's does: it asks the sink where it
//! had got to, delivers what comes after that, and delivers a batch again
//! when it failed. After every start the files must hold each partition's
//! records from its first up to the position the sink reports, once and in
//! order, and that position must not be below the last one a delivery was
//! acknowledged for. The last test breaks the disk's syncs and expects the
//! same check to say so, which is how it is known that the check can fail.

mod common;

use std::io;
use std::sync::Arc;

use common::Rec;
use zero_rs_sinks::{JsonlConfig, JsonlSink};
use zr_base::Rng;
use zr_core::{PartitionId, Sink};
use zr_io::{Dir, Faults, File, IoBuf, Pending, SimClock, SimDisk};

const SEEDS: u64 = 48;
const PARTITIONS: usize = 3;
const RECORDS: u64 = 60;
const STEPS: u64 = 400;
const DIR: &str = "sink";

/// The log of one partition: records at positions 1, 2, 3 and so on, with
/// keys and facts of every kind, some long enough to cross a sector.
fn log(partition: PartitionId, rng: &mut Rng) -> Vec<Rec> {
    (1..=RECORDS)
        .map(|lsn| match rng.below(5) {
            0 => Rec::new(partition, lsn, b"", &[]),
            1 => {
                let mut raw = vec![0u8; rng.below(700) as usize];
                rng.fill(&mut raw);
                Rec::new(partition, lsn, &raw[..raw.len().min(8)], &[&raw])
            }
            2 => Rec::new(
                partition,
                lsn,
                "caf\u{e9} \"quoted\" \\ \u{2028}".as_bytes(),
                &[b"{\"amount\":5}", b"", b"tenant\x1Fkey"],
            ),
            _ => Rec::plain(partition, lsn),
        })
        .collect()
}

/// What happened in the runs, counted to show they were worth something.
#[derive(Debug, Default)]
struct Counts {
    crashes: u64,
    restarts: u64,
    /// Deliveries and questions that failed.
    failed: u64,
    /// Starts at which a partition had more than was acknowledged: records
    /// of a batch that failed and reached the disk all the same.
    ahead: u64,
    files: u64,
}

impl Counts {
    fn add(&mut self, other: &Counts) {
        self.crashes += other.crashes;
        self.restarts += other.restarts;
        self.failed += other.failed;
        self.ahead += other.ahead;
        self.files += other.files;
    }
}

struct Run {
    seed: u64,
    disk: SimDisk,
    dir: Arc<dyn Dir>,
    config: JsonlConfig,
    logs: Vec<Vec<Rec>>,
    /// Where each partition's follower is, once it has asked the sink.
    at: [Option<u64>; PARTITIONS],
    /// The last position a delivery of each partition was acknowledged for.
    acked: [u64; PARTITIONS],
    counts: Counts,
}

impl Run {
    /// Opens the sink, trying again while a sync on the way fails, and
    /// checks what its files hold.
    fn start(&mut self) -> Result<JsonlSink, String> {
        self.at = [None; PARTITIONS];
        let mut last = String::new();
        for _ in 0..20 {
            match JsonlSink::open_in(self.dir.clone(), self.config.clone()) {
                Ok(mut sink) => {
                    self.check(&mut sink)?;
                    return Ok(sink);
                }
                Err(error) => last = error.0,
            }
        }
        Err(format!(
            "seed {}: the sink does not open: {last}",
            self.seed
        ))
    }

    /// The files, read the way any reader of JSON would, hold each
    /// partition's records up to its position, and nothing acknowledged is
    /// missing.
    fn check(&mut self, sink: &mut JsonlSink) -> Result<(), String> {
        let seed = self.seed;
        let mut files = Vec::new();
        for name in self
            .dir
            .list()
            .map_err(|error| format!("seed {seed}: {error}"))?
        {
            if let Some(number) = common::number_of("facts", &name) {
                let bytes = self
                    .disk
                    .read_file(DIR, &name)
                    .ok_or_else(|| format!("seed {seed}: {name} cannot be read"))?;
                files.push((number, bytes));
            }
        }
        files.sort();
        self.counts.files = files.len() as u64;
        let records = match std::panic::catch_unwind(|| common::read_files(&files)) {
            Ok(records) => records,
            Err(_) => {
                let bad = files.iter().find(|(number, bytes)| {
                    std::panic::catch_unwind(|| {
                        common::parse_file(bytes, &format!("file {number}"))
                    })
                    .is_err()
                });
                let newest = files.last().map(|(number, _)| *number);
                return Err(format!(
                    "seed {seed}: the files do not read back: file {:?} of {newest:?}",
                    bad.map(|(number, _)| *number)
                ));
            }
        };
        for (partition, log) in self.logs.iter().enumerate() {
            let position = sink
                .position(partition as PartitionId)
                .map_err(|error| format!("seed {seed}: {error}"))?
                .0;
            let acked = self.acked[partition];
            if position < acked {
                return Err(format!(
                    "seed {seed}: partition {partition} is at {position}, \
                     but was acknowledged up to {acked}"
                ));
            }
            if position > acked {
                self.counts.ahead += 1;
            }
            let held = common::of_partition(&records, partition as PartitionId);
            if position > RECORDS || held != log[..position as usize] {
                return Err(format!(
                    "seed {seed}: the files do not hold the records of partition \
                     {partition} up to {position} once and in order"
                ));
            }
        }
        Ok(())
    }

    /// One partition's follower takes a step: it asks where the sink is,
    /// or delivers a batch, now and then with records the sink has already.
    fn step(&mut self, sink: &mut JsonlSink, rng: &mut Rng) -> Result<(), String> {
        let partition = rng.below(PARTITIONS as u64) as usize;
        let Some(at) = self.at[partition] else {
            match sink.position(partition as PartitionId) {
                Ok(position) => self.at[partition] = Some(position.0),
                Err(_) => self.counts.failed += 1,
            }
            return Ok(());
        };
        let again = if rng.chance(1, 4) { rng.range(1, 3) } else { 0 };
        let from = at.saturating_sub(again);
        let to = (at + rng.range(1, 6)).min(RECORDS);
        if from == to {
            return Ok(());
        }
        let batch = &self.logs[partition][from as usize..to as usize];
        match common::deliver(sink, batch) {
            Ok(()) => {
                self.at[partition] = Some(to);
                self.acked[partition] = self.acked[partition].max(to);
                let position = sink.position(partition as PartitionId);
                if !matches!(position, Ok(position) if position.0 == to) {
                    return Err(format!(
                        "seed {}: partition {partition} delivered up to {to} is at {position:?}",
                        self.seed
                    ));
                }
            }
            Err(_) => self.counts.failed += 1,
        }
        Ok(())
    }

    fn done(&self) -> bool {
        self.at.iter().all(|at| *at == Some(RECORDS))
    }
}

/// Runs a sink on a disk that fails and crashes, then lets the disk heal,
/// delivers everything, crashes once more and looks.
fn run(seed: u64, lie: bool) -> Result<Counts, String> {
    let disk = SimDisk::new(seed, SimClock::new(0));
    let crash_keep = if lie || seed.is_multiple_of(2) {
        (0, 1)
    } else {
        (1, 3)
    };
    let faulty = Faults {
        sync_fail: (1, 12),
        write_fail: (1, 25),
        crash_keep,
        ..Faults::default()
    };
    disk.set_faults(faulty.clone());
    let dir = match lie {
        false => disk.dir(DIR),
        true => Arc::new(UnsyncedDir(disk.dir(DIR))) as Arc<dyn Dir>,
    };
    let mut config = JsonlConfig::new(DIR);
    config.max_file_bytes = 1_500;
    let mut rng = Rng::new(seed ^ 0x51_4D);
    let logs = (0..PARTITIONS)
        .map(|partition| log(partition as PartitionId, &mut rng))
        .collect();
    let mut run = Run {
        seed,
        disk: disk.clone(),
        dir,
        config,
        logs,
        at: [None; PARTITIONS],
        acked: [0; PARTITIONS],
        counts: Counts::default(),
    };

    let mut sink = run.start()?;
    for _ in 0..STEPS {
        match rng.below(24) {
            0 => {
                drop(sink);
                disk.crash();
                run.counts.crashes += 1;
                sink = run.start()?;
            }
            1 => {
                drop(sink);
                run.counts.restarts += 1;
                sink = run.start()?;
            }
            2 => disk.fail_next_syncs_in(DIR, rng.range(1, 3) as u32),
            3 => disk.fail_next_writes_in(DIR, 1),
            _ => run.step(&mut sink, &mut rng)?,
        }
    }

    disk.set_faults(Faults {
        sync_fail: (0, 1),
        write_fail: (0, 1),
        ..faulty
    });
    disk.fail_next_syncs_in(DIR, 0);
    disk.fail_next_writes_in(DIR, 0);
    let mut steps = 0;
    while !run.done() {
        steps += 1;
        if steps > 10_000 {
            return Err(format!("seed {seed}: the followers never caught up"));
        }
        run.step(&mut sink, &mut rng)?;
    }
    drop(sink);
    disk.crash();
    run.counts.crashes += 1;
    let mut sink = run.start()?;
    for partition in 0..PARTITIONS {
        let position = sink.position(partition as PartitionId);
        if !matches!(position, Ok(position) if position.0 == RECORDS) {
            return Err(format!(
                "seed {seed}: partition {partition} ended at {position:?}"
            ));
        }
    }
    Ok(run.counts)
}

#[test]
fn every_acknowledged_record_is_in_the_files_once_and_in_order_whatever_the_disk_does() {
    let mut total = Counts::default();
    for seed in 0..SEEDS {
        let counts = run(seed, false).unwrap_or_else(|error| panic!("{error}"));
        total.add(&counts);
    }
    println!("{total:?}");
    // The runs are worth something only if the disk did crash and fail,
    // with records on the way, and the sink did begin new files.
    assert!(total.crashes >= 10 * SEEDS, "{total:?}");
    assert!(total.restarts >= 10 * SEEDS, "{total:?}");
    assert!(total.failed >= 10 * SEEDS, "{total:?}");
    assert!(total.ahead >= SEEDS / 4, "{total:?}");
    assert!(total.files >= 8 * SEEDS, "{total:?}");
}

#[test]
fn a_disk_that_does_not_sync_what_is_appended_is_caught_at_every_seed() {
    for seed in 0..SEEDS {
        assert!(run(seed, true).is_err(), "seed {seed} passed");
    }
}

/// A directory whose files, once opened again, say a sync succeeded
/// without syncing. A file it creates is synced: the sink's headers reach
/// the disk, and none of its records do.
struct UnsyncedDir(Arc<dyn Dir>);

impl Dir for UnsyncedDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.0.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.0.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(Box::new(UnsyncedFile(self.0.open(name)?)))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.0.create(name)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.0.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.0.rename(from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.0.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.0.subdir(name)
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.0.begin_prepare(name, len)
    }
}

/// A file whose sync does nothing and says it succeeded.
struct UnsyncedFile(Box<dyn File>);

impl File for UnsyncedFile {
    fn len(&self) -> io::Result<u64> {
        self.0.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.0.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.0.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.0.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.0.poll_write_sync()
    }
}
