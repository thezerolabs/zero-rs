//! A log halted from another thread than its writer's begins nothing more on
//! the disk: no append and no record of a close. What it had begun goes on
//! to its end.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zr_core::{Log, LogError, Lsn, Records};
use zr_io::{Dir, Faults, File, Pending, SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

const SEGMENT: u64 = 16384;

const SECRET: u64 = 0x6a09_e667_f3bc_c908;

const DIR: &str = "wal";

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir(DIR),
        WalConfig {
            segment_size: SEGMENT,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
}

fn one(payload: &[u8]) -> Records {
    let mut records = Records::new();
    records.push(payload);
    records
}

/// Waits for the append in flight.
fn finish(wal: &mut Wal, clock: &SimClock) -> Result<Lsn, LogError> {
    loop {
        if let Some(result) = wal.poll_append() {
            return result;
        }
        clock.advance(25_000);
    }
}

/// Every file of the log, with what it holds.
fn files(disk: &SimDisk) -> Vec<(String, Vec<u8>)> {
    let dir = disk.dir(DIR);
    let mut names = dir.list().unwrap();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let file = dir.open(&name).unwrap();
            let mut bytes = vec![0; file.len().unwrap() as usize];
            let read = file.read_at(0, &mut bytes).unwrap();
            bytes.truncate(read);
            (name, bytes)
        })
        .collect()
}

#[test]
fn a_log_halted_from_another_thread_ends_what_it_began_and_begins_nothing_more() {
    let (disk, clock) = sim(7);
    let mut wal = open(&disk).unwrap();
    wal.begin_append(&one(b"one")).unwrap();
    assert_eq!(finish(&mut wal, &clock).unwrap(), Lsn(1));

    wal.begin_append(&one(b"two")).unwrap();
    let halt = wal.halt_handle().expect("a log of files can be halted");
    std::thread::spawn(move || halt.halt()).join().unwrap();
    // The append begun before the halt goes on to its end.
    assert_eq!(finish(&mut wal, &clock).unwrap(), Lsn(2));
    let before = files(&disk);

    assert!(
        matches!(wal.begin_append(&one(b"three")), Err(LogError::Stopped)),
        "a halted log took an append"
    );
    assert!(
        matches!(wal.close(), Err(LogError::Stopped)),
        "a halted log recorded a close"
    );
    drop(wal);
    assert!(files(&disk) == before, "a halted log changed its files");

    let wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(2));
}

/// A directory whose segments, prepared at once as the simulated disk
/// prepares them, are told of as ready only while `ready` is set.
struct Held {
    inner: Arc<dyn Dir>,
    ready: Arc<AtomicBool>,
}

struct HeldPending {
    inner: Box<dyn Pending>,
    ready: Arc<AtomicBool>,
}

impl Pending for HeldPending {
    fn poll(&mut self) -> Option<io::Result<()>> {
        if self.ready.load(Ordering::SeqCst) {
            self.inner.poll()
        } else {
            None
        }
    }
}

impl Dir for Held {
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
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

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        Box::new(HeldPending {
            inner: self.inner.begin_prepare(name, len),
            ready: self.ready.clone(),
        })
    }

    fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(
        &self,
        name: &str,
    ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }
}

/// The end of the append in flight, if it ends within `polls` polls.
fn within(wal: &mut Wal, clock: &SimClock, polls: usize) -> Option<Result<Lsn, LogError>> {
    for _ in 0..polls {
        if let Some(result) = wal.poll_append() {
            return Some(result);
        }
        clock.advance(25_000);
    }
    None
}

/// An append that waits for its next segment when the log is halted does
/// not roll onto it once it is ready: the append fails, and no file of the
/// log changes, the segment prepared before the halt included.
#[test]
fn a_log_halted_while_an_append_waits_for_its_next_segment_does_not_roll_onto_it() {
    let (disk, clock) = sim(11);
    // A write ends at once and nothing fails, so that an append that does
    // not end is one waiting for its segment.
    disk.set_faults(Faults {
        sync_fail: (0, 1),
        write_fail: (0, 1),
        latency: (0, 0),
        ..Faults::default()
    });
    let ready = Arc::new(AtomicBool::new(true));
    let dir: Arc<dyn Dir> = Arc::new(Held {
        inner: disk.dir(DIR),
        ready: ready.clone(),
    });
    let mut wal = Wal::open_with_secret(
        dir,
        WalConfig {
            segment_size: SEGMENT,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
    .unwrap();
    // Every segment prepared from here on waits to be told of.
    ready.store(false, Ordering::SeqCst);
    let payload = [7u8; 1024];
    let mut last = Lsn(0);
    loop {
        wal.begin_append(&one(&payload)).unwrap();
        match within(&mut wal, &clock, 1000) {
            Some(lsn) => last = lsn.unwrap(),
            None => break,
        }
        assert!(last.0 < 100, "no append waited for a segment");
    }
    assert!(last.0 > 0, "the first append waited");
    let before = files(&disk);

    let halt = wal.halt_handle().expect("a log of files can be halted");
    std::thread::spawn(move || halt.halt()).join().unwrap();
    // A log not halted rolls onto the segment now.
    ready.store(true, Ordering::SeqCst);
    let ended = within(&mut wal, &clock, 1000);
    assert!(
        matches!(ended, Some(Err(LogError::Stopped))),
        "the append that waited for its segment ended as {ended:?}"
    );
    drop(wal);
    assert!(
        files(&disk) == before,
        "a halted log rolled onto its next segment"
    );

    let wal = open(&disk).unwrap();
    assert_eq!(wal.last(), last);
}
