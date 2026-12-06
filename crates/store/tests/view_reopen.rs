//! What the view store's open writes, and what a crash or a failure during
//! it can cost. The open writes nothing over an acknowledged record: after a
//! clean stop it writes nothing into the journal, and after any other stop
//! it writes a copy of the last record after the journal's end (D514).

use zero_rs_store::{FileViewStore, ViewConfig};
use zr_base::crc::crc32c_append;
use zr_base::crc32c;
use zr_core::{Lsn, StoreError, Submitted, ViewBatch, ViewStore};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::stores::{IoSteps, StepKind};

const DIR: &str = "view";
/// The write unit of the simulated disk's files. A journal's header has the
/// first unit to itself, and each record here fits in the unit it starts.
const UNIT: u64 = 4096;
const SEEDS: u64 = 300;
/// The journal of generation 0, which every journal here is: no test
/// commits enough for a compaction.
const JOURNAL: &str = "view-00000000000000000000.journal";

/// The batch of commit `n` in the run of `seed`: one put of 100 to 999
/// bytes, so that its record fits in one unit.
fn batch(seed: u64, n: u64) -> ViewBatch {
    let mut batch = ViewBatch::new();
    batch.put(key(n), value(seed, n));
    batch
}

fn key(n: u64) -> Vec<u8> {
    format!("key/{n}").into_bytes()
}

fn value(seed: u64, n: u64) -> Vec<u8> {
    let len = 100 + ((seed * 37 + n * 11) % 900) as usize;
    vec![(n as u8) ^ 0x5a; len]
}

fn open(disk: &SimDisk) -> Result<FileViewStore, StoreError> {
    FileViewStore::open(disk.dir(DIR), ViewConfig::default())
}

/// Whether `store` holds the batches of commits 1 to its checkpoint of the
/// run of `seed`, and nothing else.
fn holds(store: &FileViewStore, seed: u64) -> bool {
    let at = store.checkpoint().0;
    store.len() as u64 == at
        && (1..=at).all(|n| store.get(&key(n)).unwrap() == Some(value(seed, n)))
}

/// How the store before the open under test stopped.
#[derive(Clone, Copy, Debug)]
enum Stop {
    /// Dropped, every commit acknowledged and nothing failed.
    Clean,
    /// Its process died, and the machine stayed up with every write in its
    /// cache.
    Unclean,
}

/// A disk whose view holds 3 to 6 acknowledged commits, its store stopped
/// as `stop` says. Gives the number of commits.
fn filled(seed: u64, stop: Stop) -> (SimDisk, u64) {
    let disk = SimDisk::new(seed, SimClock::new(0));
    let mut store = open(&disk).unwrap();
    let commits = 3 + seed % 4;
    for n in 1..=commits {
        store.commit(&batch(seed, n), Lsn(n)).unwrap();
    }
    if let Stop::Unclean = stop {
        disk.crash_process();
    }
    drop(store);
    (disk, commits)
}

/// At a crash, every write not synced is torn and none is kept whole: with
/// `blocks`, in physical blocks of 4 KiB, a block left as noise from end to
/// end; otherwise in sectors, each sector a write covered in part left as
/// noise.
fn tearing(blocks: bool) -> Faults {
    Faults {
        crash_keep: (0, 1),
        crash_tear: (1, 1),
        crash_scramble: if blocks { (0, 1) } else { (1, 1) },
        crash_tear_block: if blocks { (1, 1) } else { (0, 1) },
        ..Faults::default()
    }
}

/// The opens after a crash or a failure, and what they found.
#[derive(Default)]
struct Tally {
    runs: u64,
    lost: u64,
    refused: u64,
    examples: Vec<String>,
}

impl Tally {
    /// Opens the view on `disk`, which `commits` acknowledged commits of the
    /// run of `seed` went into, and counts an acknowledged commit lost, a
    /// batch not as committed, or a refusal.
    fn reopen(&mut self, disk: &SimDisk, seed: u64, commits: u64, what: &str) {
        self.runs += 1;
        let wrong = match open(disk) {
            Ok(store) if store.checkpoint() < Lsn(commits) || !holds(&store, seed) => {
                self.lost += 1;
                format!(
                    "{what}: {commits} acknowledged, opened at checkpoint {}",
                    store.checkpoint()
                )
            }
            Ok(_) => return,
            Err(e) => {
                self.refused += 1;
                format!("{what}: refused: {e}")
            }
        };
        if self.examples.len() < 5 {
            self.examples.push(wrong);
        }
    }

    fn line(&self, what: &str) -> String {
        format!(
            "{what}: {} runs, an acknowledged commit lost in {}, refused in {}; {:?}",
            self.runs, self.lost, self.refused, self.examples
        )
    }
}

/// A crash at any step of an open, after a clean stop or not, with every
/// write the open made torn in sectors or in whole blocks of 4 KiB, loses
/// no acknowledged commit, and the next open takes what it left. Before,
/// the open wrote the last record again in place, and a block left as noise
/// took the record with it.
#[test]
fn a_crash_at_any_step_of_an_open_loses_no_acknowledged_commit_whatever_the_tear() {
    let mut lines = Vec::new();
    let mut bad = false;
    for stop in [Stop::Clean, Stop::Unclean] {
        for blocks in [false, true] {
            let mut tally = Tally::default();
            let mut most = 0;
            for seed in 0..SEEDS {
                let (disk, _) = filled(seed, stop);
                let count = IoSteps::new();
                let store =
                    FileViewStore::open(count.wrap(disk.dir(DIR)), ViewConfig::default()).unwrap();
                let total = count.count();
                drop(store);
                most = most.max(total);
                for step in 1..=total {
                    let (disk, commits) = filled(seed, stop);
                    disk.set_faults(tearing(blocks));
                    let crash = disk.clone();
                    let steps = IoSteps::crash_at(step, move || crash.crash());
                    drop(FileViewStore::open(
                        steps.wrap(disk.dir(DIR)),
                        ViewConfig::default(),
                    ));
                    assert!(steps.crashed(), "seed {seed}: no step {step} of {total}");
                    disk.set_faults(Faults::default());
                    tally.reopen(&disk, seed, commits, &format!("seed {seed}, step {step}"));
                }
            }
            let tear = if blocks { "whole blocks" } else { "sectors" };
            let line = tally.line(&format!(
                "{stop:?} stop, a crash at each step of an open (at most {most}), torn in {tear}"
            ));
            eprintln!("{line}");
            bad |= tally.lost + tally.refused > 0;
            lines.push(line);
        }
    }
    assert!(!bad, "{lines:#?}");
}

/// After an unclean stop the open must write. A write of it that fails part
/// of the way through, and then a crash that leaves each sector the write
/// covered in part as noise, loses no acknowledged commit.
#[test]
fn a_write_that_fails_part_of_the_way_through_an_open_then_a_crash_loses_no_acknowledged_commit() {
    let mut tally = Tally::default();
    for seed in 0..SEEDS {
        let (disk, commits) = filled(seed, Stop::Unclean);
        disk.set_faults(tearing(false));
        disk.fail_next_writes(1);
        let opened = open(&disk);
        assert!(
            opened.is_err(),
            "seed {seed}: the open wrote nothing, or did not see its write fail"
        );
        drop(opened);
        disk.crash();
        disk.set_faults(Faults::default());
        tally.reopen(&disk, seed, commits, &format!("seed {seed}"));
    }
    let line = tally.line("a failed write at an open after an unclean stop, then a crash");
    eprintln!("{line}");
    assert_eq!(tally.lost + tally.refused, 0, "{line}");
}

/// A record whose sync failed is whole in the cache and maybe not on the
/// disk. An open after the process died reads it and gives it out, so it
/// must be on the disk before anything follows it: a later crash of the
/// machine then loses neither it nor what follows. This holds with the
/// rewrite in place as well; it holds the copy to the same.
#[test]
fn a_record_whose_sync_failed_and_that_an_open_gave_out_survives_a_later_crash() {
    let mut given = 0;
    for seed in 0..SEEDS {
        let disk = SimDisk::new(seed, SimClock::new(0));
        let mut store = open(&disk).unwrap();
        let commits = 2 + seed % 3;
        for n in 1..=commits {
            store.commit(&batch(seed, n), Lsn(n)).unwrap();
        }
        // The failed sync settles, at random, what reaches the disk of the
        // write it covered, and tears it whenever it can.
        disk.set_faults(tearing(seed % 2 == 1));
        disk.fail_next_syncs(1);
        let next = commits + 1;
        assert!(store.commit(&batch(seed, next), Lsn(next)).is_err());
        disk.crash_process();
        drop(store);
        disk.set_faults(Faults::default());
        let mut store = open(&disk).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        let at = store.checkpoint().0;
        assert!(holds(&store, seed), "seed {seed}");
        if at == next {
            given += 1;
        }
        store.commit(&batch(seed, at + 1), Lsn(at + 1)).unwrap();
        disk.set_faults(tearing(seed % 2 == 1));
        disk.crash();
        drop(store);
        disk.set_faults(Faults::default());
        let store = open(&disk).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        assert_eq!(store.checkpoint(), Lsn(at + 1), "seed {seed}");
        assert!(holds(&store, seed), "seed {seed}");
    }
    assert_eq!(
        given, SEEDS,
        "every open gave out the record whose sync failed"
    );
}

fn names(disk: &SimDisk) -> Vec<String> {
    let mut names = disk.dir(DIR).list().unwrap();
    names.sort();
    names
}

/// After a clean stop an open writes nothing into the journal. After an
/// unclean one it writes one unit after the journal's end, a copy of the
/// last record, which reads back as that record: the view is as it was.
#[test]
fn an_open_writes_into_the_journal_only_after_an_unclean_stop_and_then_one_unit_after_its_end() {
    let seed = 7;
    let disk = SimDisk::new(seed, SimClock::new(0));
    let mut store = open(&disk).unwrap();
    for n in 1..=3 {
        store.commit(&batch(seed, n), Lsn(n)).unwrap();
    }
    let len = store.journal_bytes();
    assert_eq!(len, 3 * UNIT);
    drop(store);
    assert_eq!(names(&disk), [JOURNAL]);

    let steps = IoSteps::new();
    let mut store = FileViewStore::open(steps.wrap(disk.dir(DIR)), ViewConfig::default()).unwrap();
    let trace = steps.trace();
    assert!(!trace.contains(&StepKind::Write), "{trace:?}");
    assert_eq!(store.journal_bytes(), len);
    assert_eq!(names(&disk), [JOURNAL, "view.open"]);

    for copies in 1..=2 {
        disk.crash_process();
        drop(store);
        store = open(&disk).unwrap();
        assert_eq!(store.journal_bytes(), len + copies * UNIT);
        assert_eq!(store.checkpoint(), Lsn(3));
        assert!(holds(&store, seed));
    }
    store.commit(&batch(seed, 4), Lsn(4)).unwrap();
    drop(store);
    assert_eq!(names(&disk), [JOURNAL]);
    let store = open(&disk).unwrap();
    assert_eq!(store.journal_bytes(), len + 3 * UNIT);
    assert_eq!(store.checkpoint(), Lsn(4));
    assert!(holds(&store, seed));
}

/// A journal of three records, at units 1 to 3, and two copies of the
/// third, at units 4 and 5, which two opens after unclean stops wrote; its
/// store then stopped cleanly.
fn with_two_copies(seed: u64) -> SimDisk {
    let disk = SimDisk::new(seed, SimClock::new(0));
    let mut store = open(&disk).unwrap();
    for n in 1..=3 {
        store.commit(&batch(seed, n), Lsn(n)).unwrap();
    }
    for _ in 0..2 {
        disk.crash_process();
        drop(store);
        store = open(&disk).unwrap();
    }
    assert_eq!(store.journal_bytes(), 5 * UNIT);
    drop(store);
    disk
}

fn read_unit(disk: &SimDisk, unit: u64) -> Vec<u8> {
    let file = disk.dir(DIR).open(JOURNAL).unwrap();
    let mut bytes = vec![0u8; UNIT as usize];
    assert_eq!(file.read_at(unit * UNIT, &mut bytes).unwrap(), bytes.len());
    bytes
}

fn write_unit(disk: &SimDisk, unit: u64, bytes: &[u8]) {
    let mut file = disk.dir(DIR).open(JOURNAL).unwrap();
    file.write_at(unit * UNIT, bytes).unwrap();
    file.sync().unwrap();
}

/// Flips a byte of the payload of the record at `unit`, so that it fails
/// its checksum, as a write the disk did not finish leaves it.
fn damage(disk: &SimDisk, unit: u64) {
    let mut bytes = read_unit(disk, unit);
    bytes[20] ^= 0xff;
    write_unit(disk, unit, &bytes);
}

/// A record whose bytes the disk does not hold, after a sync that failed,
/// is read from a copy after it that the open after the failure wrote, and
/// so is one whose copies were damaged too, but for the last.
#[test]
fn a_damaged_record_is_read_from_a_whole_copy_after_it() {
    for damaged in [&[3][..], &[3, 4], &[4], &[4, 5], &[3, 5]] {
        let seed = 21;
        let disk = with_two_copies(seed);
        for &unit in damaged {
            damage(&disk, unit);
        }
        let store = open(&disk).unwrap_or_else(|e| panic!("units {damaged:?} damaged: {e}"));
        assert_eq!(store.checkpoint(), Lsn(3), "units {damaged:?} damaged");
        assert!(holds(&store, seed), "units {damaged:?} damaged");
    }
}

/// Puts into the copy at `unit` the offset of another record as the one it
/// copies, with checksums that fit.
fn name_in_copy(disk: &SimDisk, unit: u64, names: u64) {
    let mut bytes = read_unit(disk, unit);
    assert_eq!(&bytes[0..4], b"ZRVC", "unit {unit} holds a copy");
    let len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    bytes[16..24].copy_from_slice(&(names * UNIT).to_le_bytes());
    let payload = crc32c(&bytes[16..16 + len]);
    bytes[8..12].copy_from_slice(&payload.to_le_bytes());
    let crc = crc32c_append(crc32c(&0u64.to_le_bytes()), &(unit * UNIT).to_le_bytes());
    let crc = crc32c_append(crc, &bytes[..12]);
    bytes[12..16].copy_from_slice(&crc.to_le_bytes());
    write_unit(disk, unit, &bytes);
}

/// A copy is trusted only where it can stand: after the record it copies,
/// or after its other copies, or after the damage that record left. One
/// that names another record is corruption, whether or not the record
/// before it is whole; so is a record of either kind after damage that no
/// copy explains.
#[test]
fn a_copy_that_does_not_follow_the_record_it_names_is_reported() {
    let seed = 22;
    for damaged in [&[][..], &[3]] {
        let disk = with_two_copies(seed);
        name_in_copy(&disk, 4, 2);
        for &unit in damaged {
            damage(&disk, unit);
        }
        match open(&disk) {
            Err(StoreError::Corrupt(what)) => {
                assert!(what.contains("offset 16384"), "{what}");
            }
            other => panic!(
                "units {damaged:?} damaged: {:?}",
                other.map(|s| s.checkpoint())
            ),
        }
    }
    let disk = with_two_copies(seed);
    damage(&disk, 2);
    match open(&disk) {
        Err(StoreError::Corrupt(what)) => assert!(what.contains("offset 8192"), "{what}"),
        other => panic!("{:?}", other.map(|s| s.checkpoint())),
    }
}

/// Puts at `unit` a copy of the record at unit `of`, as an open writes one.
fn copy_into(disk: &SimDisk, unit: u64, of: u64) {
    let record = read_unit(disk, of);
    assert_ne!(
        &record[0..4],
        b"ZRVC",
        "unit {of} holds the record of a batch"
    );
    let len = u32::from_le_bytes(record[4..8].try_into().unwrap()) as usize;
    let mut bytes = vec![0u8; UNIT as usize];
    bytes[0..4].copy_from_slice(b"ZRVC");
    bytes[4..8].copy_from_slice(&(8 + len as u32).to_le_bytes());
    bytes[16..24].copy_from_slice(&(of * UNIT).to_le_bytes());
    bytes[24..24 + len].copy_from_slice(&record[16..16 + len]);
    let payload = crc32c(&bytes[16..24 + len]);
    bytes[8..12].copy_from_slice(&payload.to_le_bytes());
    let crc = crc32c_append(crc32c(&0u64.to_le_bytes()), &(unit * UNIT).to_le_bytes());
    let crc = crc32c_append(crc, &bytes[..12]);
    bytes[12..16].copy_from_slice(&crc.to_le_bytes());
    write_unit(disk, unit, &bytes);
}

/// Puts a byte other than zero into the zeros after the record at `unit`.
fn dirty_zeros(disk: &SimDisk, unit: u64) {
    let mut bytes = read_unit(disk, unit);
    assert_eq!(bytes[UNIT as usize - 1], 0);
    bytes[UNIT as usize - 1] = 0x5a;
    write_unit(disk, unit, &bytes);
}

/// What failed syncs can leave before a whole copy does not count against
/// it: a copy that a failed sync did not save can leave the bytes it was
/// written over, the header of a batch among them, before a later copy of
/// the same record, and the zeros after a record that a copy follows may
/// be anything. The zeros before the record of a batch count; a copy of
/// the record before the damage that holds another batch is reported by
/// `a_copy_that_does_not_follow_the_record_it_names_is_reported`.
#[test]
fn a_copy_stands_after_what_failed_syncs_can_leave_before_it() {
    let seed = 23;
    let disk = with_two_copies(seed);
    damage(&disk, 3);
    copy_into(&disk, 4, 2);
    {
        let mut file = disk.dir(DIR).open(JOURNAL).unwrap();
        file.set_len(5 * UNIT).unwrap();
        file.sync().unwrap();
    }
    let store = open(&disk).unwrap_or_else(|e| panic!("a copy of the record before: {e}"));
    assert_eq!(store.checkpoint(), Lsn(2));
    assert!(holds(&store, seed));
    drop(store);

    let disk = with_two_copies(seed);
    dirty_zeros(&disk, 3);
    let store = open(&disk).unwrap_or_else(|e| panic!("damaged zeros before a copy: {e}"));
    assert_eq!(store.checkpoint(), Lsn(3));
    assert!(holds(&store, seed));
    drop(store);

    let disk = with_two_copies(seed);
    dirty_zeros(&disk, 2);
    match open(&disk) {
        Err(StoreError::Corrupt(what)) => {
            assert!(
                what.contains("the padding after the record at offset 8192"),
                "{what}"
            );
        }
        other => panic!("{:?}", other.map(|s| s.checkpoint())),
    }
}

/// Every open makes an empty file, its mark, before it changes anything: a
/// directory that refuses one refuses the open, naming the view, and the
/// files are left as they were.
#[test]
fn an_open_in_a_directory_that_refuses_an_empty_file_is_refused_naming_the_view() {
    let seed = 11;
    let disk = SimDisk::new(seed, SimClock::new(0));
    let mut store = open(&disk).unwrap();
    for n in 1..=2 {
        store.commit(&batch(seed, n), Lsn(n)).unwrap();
    }
    drop(store);
    let before = (names(&disk), read_unit(&disk, 2));
    disk.fail_next_creates_in(DIR, 1_000);
    for _ in 0..2 {
        match open(&disk) {
            Ok(_) => panic!("an open went on in a directory that refuses an empty file"),
            Err(e) => {
                let text = e.to_string();
                assert!(
                    text.contains("view") && text.contains("empty file"),
                    "{text}"
                );
            }
        }
        assert_eq!((names(&disk), read_unit(&disk, 2)), before);
    }
    disk.fail_next_creates_in(DIR, 0);
    let store = open(&disk).unwrap();
    assert_eq!(store.checkpoint(), Lsn(2));
    assert!(holds(&store, seed));
}

/// An open after an unclean stop needs room for a copy of the last record.
/// With none it is refused, naming the view and the room, and changes
/// nothing; once there is room it opens as the view was.
#[test]
fn an_open_that_must_copy_the_last_record_on_a_full_disk_is_refused_until_there_is_room() {
    let seed = 12;
    let (disk, commits) = filled(seed, Stop::Unclean);
    let len = disk.dir(DIR).open(JOURNAL).unwrap().len().unwrap();
    disk.set_room(Some(0));
    for _ in 0..2 {
        match open(&disk) {
            Ok(_) => panic!("an open that had to write found room on a full disk"),
            Err(e) => {
                let text = e.to_string();
                assert!(text.contains("view") && text.contains("no room"), "{text}");
            }
        }
        assert_eq!(disk.dir(DIR).open(JOURNAL).unwrap().len().unwrap(), len);
    }
    disk.set_room(None);
    let store = open(&disk).unwrap();
    assert_eq!(store.checkpoint(), Lsn(commits));
    assert!(holds(&store, seed));
    assert_eq!(store.journal_bytes(), (commits + 1) * UNIT);
}

/// `close` makes every batch taken by `submit` durable and applied and
/// removes the mark, so that the next open writes nothing into the journal.
/// A store that has failed keeps the mark, and its close says so; so does a
/// store dropped with a write in flight. The next open copies the last
/// record.
#[test]
fn close_lands_what_was_submitted_and_leaves_the_mark_only_after_a_failure_or_a_write_in_flight() {
    let seed = 31;
    let disk = SimDisk::new(seed, SimClock::new(0));
    // A write taken by `submit` ends at once, rather than when the clock,
    // which stands still here, moves on.
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let mut store = open(&disk).unwrap();
    store.commit(&batch(seed, 1), Lsn(1)).unwrap();
    for n in 2..=4 {
        let taken = store.submit(batch(seed, n), Lsn(n)).unwrap();
        assert!(matches!(taken, Submitted::Taken));
    }
    store.close().unwrap();
    assert_eq!(names(&disk), [JOURNAL]);

    let steps = IoSteps::new();
    let mut store = FileViewStore::open(steps.wrap(disk.dir(DIR)), ViewConfig::default()).unwrap();
    let trace = steps.trace();
    assert!(!trace.contains(&StepKind::Write), "{trace:?}");
    assert_eq!(store.checkpoint(), Lsn(4));
    assert!(holds(&store, seed));
    let len = store.journal_bytes();
    disk.fail_next_syncs(1);
    assert!(store.commit(&batch(seed, 5), Lsn(5)).is_err());
    assert!(store.close().is_err());
    assert_eq!(names(&disk), [JOURNAL, "view.open"]);

    // The record whose sync failed is whole in the cache: the open gives
    // it out, and so copies it.
    let store = open(&disk).unwrap();
    assert_eq!(store.checkpoint(), Lsn(5));
    assert!(holds(&store, seed));
    assert_eq!(store.journal_bytes(), len + 2 * UNIT);
    store.close().unwrap();
    assert_eq!(names(&disk), [JOURNAL]);

    let mut store = open(&disk).unwrap();
    let taken = store.submit(batch(seed, 6), Lsn(6)).unwrap();
    assert!(matches!(taken, Submitted::Taken));
    drop(store);
    assert_eq!(names(&disk), [JOURNAL, "view.open"]);
    let store = open(&disk).unwrap();
    assert!(holds(&store, seed));
    assert_eq!(
        store.journal_bytes(),
        len + 3 * UNIT + (store.checkpoint().0 - 5) * UNIT
    );
}
