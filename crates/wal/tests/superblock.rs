//! The superblock on a simulated disk: two copies written in turn, crashes
//! and failed writes and syncs at every step, and damage.

use zr_base::Rng;
use zr_core::{LogError, Lsn};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::stores::IoSteps;

use zero_rs_wal::{SUPERBLOCK_MARK_NAME, SUPERBLOCK_NAME, Superblock, SuperblockState};

const DIR: &str = "replica";
/// The write unit of a simulated disk, unless a test sets another.
const UNIT: usize = 4096;

fn sim(seed: u64) -> SimDisk {
    SimDisk::new(seed, SimClock::new(0))
}

fn open(disk: &SimDisk) -> Result<Superblock, LogError> {
    Superblock::open(disk.dir(DIR))
}

/// A state that differs from that of any other `n` in every field but
/// whether the replica is recovering, which one state in three says.
fn state(n: u64) -> SuperblockState {
    SuperblockState {
        cluster_id: 0x00c1_0057 ^ n,
        partition: n as u32 ^ 0x5a5a,
        view: n,
        voted_view: n + 1,
        commit_lsn: Lsn(n * 10),
        commit_chain_hash: n.wrapping_mul(0x9e37_79b9_7f4a_7c15),
        base: Lsn(n * 5),
        base_chain_hash: n.wrapping_mul(0xc2b2_ae3d_27d4_eb4f),
        recovering: n % 3 == 1,
    }
}

fn held(sb: &Superblock) -> (u64, SuperblockState) {
    (sb.generation(), *sb.state())
}

fn file(disk: &SimDisk) -> Vec<u8> {
    disk.read_file(DIR, SUPERBLOCK_NAME).unwrap()
}

/// Where the second copy starts in the superblock's file.
fn second(disk: &SimDisk) -> usize {
    file(disk).len() / 2
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
}

/// Sets bytes of the superblock's file, on the medium as well as in the
/// cache.
fn set(disk: &SimDisk, at: usize, new: &[u8]) {
    let old = file(disk);
    for (i, byte) in new.iter().enumerate() {
        let mask = old[at + i] ^ byte;
        if mask != 0 {
            assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, (at + i) as u64, mask));
        }
    }
}

fn number(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|text| text.parse().ok())
}

#[test]
fn a_new_superblock_is_at_generation_0_and_holds_zeros() {
    let disk = sim(1);
    let sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (0, SuperblockState::default()));
    let bytes = file(&disk);
    assert_eq!(bytes.len(), 2 * UNIT);
    assert_eq!(&bytes[..8], b"ZRSUP\0\0\x01");
    assert_eq!(u64_at(&bytes, 8), 0);
    assert!(
        bytes[512..].iter().all(|b| *b == 0),
        "the rest of the first unit, and the second copy"
    );
    assert_eq!(
        disk.dir(DIR).list().unwrap(),
        vec![SUPERBLOCK_NAME.to_string()]
    );
    drop(sb);
    disk.crash();
    let sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (0, SuperblockState::default()));
}

#[test]
fn each_write_goes_over_the_older_copy_and_outlasts_a_crash() {
    let disk = sim(2);
    let mut sb = open(&disk).unwrap();
    for g in 1..=6 {
        assert_eq!(sb.write(&state(g)).unwrap(), g);
        assert_eq!(held(&sb), (g, state(g)));
        let bytes = file(&disk);
        assert_eq!(bytes.len(), 2 * UNIT);
        let at = (g % 2) as usize * UNIT;
        assert_eq!(u64_at(&bytes, at + 8), g, "copy {}", g % 2);
        assert_eq!(u64_at(&bytes, UNIT - at + 8), g - 1, "the other copy");
        drop(sb);
        disk.crash();
        sb = open(&disk).unwrap();
        assert_eq!(held(&sb), (g, state(g)));
    }
}

#[test]
fn a_newer_copy_with_any_bit_flipped_gives_way_to_the_older_one() {
    for at in 0..512 {
        let disk = sim(3);
        let mut sb = open(&disk).unwrap();
        sb.write(&state(1)).unwrap();
        // Generation 2 is in the first copy.
        sb.write(&state(2)).unwrap();
        drop(sb);
        assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, at, 1 << (at % 8)));
        let mut sb = open(&disk).unwrap();
        assert_eq!(held(&sb), (1, state(1)), "byte {at}");
        // The next write goes over the damaged copy.
        assert_eq!(sb.write(&state(7)).unwrap(), 2);
        drop(sb);
        disk.crash();
        assert_eq!(held(&open(&disk).unwrap()), (2, state(7)), "byte {at}");
    }
}

#[test]
fn a_newer_copy_torn_at_any_byte_gives_way_to_the_older_one() {
    // A write that failed part of the way left the first `n` bytes of the
    // new copy over the old one: within a sector, which a crash alone does
    // not do.
    let disk = sim(4);
    let mut sb = open(&disk).unwrap();
    sb.write(&state(1)).unwrap();
    let at = second(&disk);
    let old = file(&disk)[at..at + 512].to_vec();
    sb.write(&state(2)).unwrap();
    sb.write(&state(3)).unwrap();
    let new = file(&disk)[at..at + 512].to_vec();
    drop(sb);
    for n in 0..=512 {
        let mut torn = new[..n].to_vec();
        torn.extend_from_slice(&old[n..]);
        set(&disk, at, &torn);
        let sb = open(&disk).unwrap();
        let expect = if torn == new {
            (3, state(3))
        } else {
            (2, state(2))
        };
        assert_eq!(held(&sb), expect, "the first {n} bytes written");
    }
}

#[test]
fn two_damaged_copies_are_reported_and_not_guessed_at() {
    let disk = sim(5);
    let mut sb = open(&disk).unwrap();
    sb.write(&state(1)).unwrap();
    drop(sb);
    assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 20, 4));
    let at = second(&disk) as u64;
    assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, at + 300, 1));
    let before = file(&disk);
    for _ in 0..2 {
        match open(&disk) {
            Err(LogError::Corrupt { detail, .. }) => {
                assert!(detail.contains("both copies"), "{detail}")
            }
            Err(e) => panic!("{e}"),
            Ok(sb) => panic!("generation {} taken from damaged copies", sb.generation()),
        }
        assert_eq!(file(&disk), before, "an open that failed wrote to the file");
    }
}

#[test]
fn a_superblock_at_the_last_generation_takes_no_write_and_keeps_its_state() {
    // Found by fuzzing: a sound copy at generation u64::MAX, which no number
    // of writes reaches. The next write was numbered by adding one, which
    // overflowed; without overflow checks it went to the first copy as
    // generation 0 and was reported done, and the next open passed over it.
    let disk = sim(9);
    let mut sb = open(&disk).unwrap();
    sb.write(&state(1)).unwrap();
    drop(sb);
    let at = second(&disk);
    let mut copy = file(&disk)[at..at + 512].to_vec();
    copy[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    let crc = zr_base::crc32c(&copy[..508]);
    copy[508..].copy_from_slice(&crc.to_le_bytes());
    set(&disk, at, &copy);
    let mut sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (u64::MAX, state(1)));
    let before = file(&disk);
    for _ in 0..2 {
        match sb.write(&state(2)) {
            Err(LogError::Corrupt { detail, .. }) => {
                assert!(detail.contains("last generation"), "{detail}")
            }
            Err(e) => panic!("{e}"),
            Ok(g) => panic!("a write after the last generation took generation {g}"),
        }
        assert_eq!(held(&sb), (u64::MAX, state(1)));
        assert_eq!(file(&disk), before, "a write that was refused wrote");
    }
    drop(sb);
    disk.crash();
    assert_eq!(held(&open(&disk).unwrap()), (u64::MAX, state(1)));
}

#[test]
fn a_superblock_file_that_is_not_two_copies_long_or_holds_only_zeros_is_reported() {
    // Two units of a power of two from 512 bytes to 64 KiB are read, and
    // hold no whole copy here; any other length is not read.
    let lengths = [
        0usize,
        1,
        511,
        512,
        1023,
        1024,
        1025,
        2048,
        3 * UNIT,
        2 * UNIT,
    ];
    for len in lengths.into_iter().chain([2 * UNIT + 2, 1 << 17, 1 << 18]) {
        let disk = sim(6);
        let dir = disk.dir(DIR);
        let mut f = dir.create(SUPERBLOCK_NAME).unwrap();
        if len > 0 {
            f.write_at(0, &vec![0u8; len]).unwrap();
        }
        f.sync().unwrap();
        dir.sync().unwrap();
        drop(f);
        assert!(
            matches!(open(&disk), Err(LogError::Corrupt { .. })),
            "{len} bytes"
        );
    }
}

#[test]
fn a_superblock_whose_making_failed_or_was_cut_short_by_a_crash_is_made_again() {
    for seed in 0..40 {
        for crash in [false, true] {
            let disk = sim(seed);
            if seed % 2 == 0 {
                disk.fail_next_syncs(1);
            } else {
                disk.fail_next_writes(1);
            }
            assert!(matches!(open(&disk), Err(LogError::Io(_))), "seed {seed}");
            assert!(!disk.dir(DIR).exists(SUPERBLOCK_NAME).unwrap());
            if crash {
                disk.crash();
            }
            let sb = open(&disk).unwrap();
            assert_eq!(held(&sb), (0, SuperblockState::default()));
            assert_eq!(
                disk.dir(DIR).list().unwrap(),
                vec![SUPERBLOCK_NAME.to_string()],
                "seed {seed}: what the failed making left is gone"
            );
        }
    }
}

#[test]
fn after_a_failed_write_or_sync_nothing_more_is_written() {
    for fail_sync in [false, true] {
        let disk = sim(7);
        let mut sb = open(&disk).unwrap();
        sb.write(&state(1)).unwrap();
        if fail_sync {
            disk.fail_next_syncs(1);
        } else {
            disk.fail_next_writes(1);
        }
        assert!(matches!(sb.write(&state(2)), Err(LogError::Io(_))));
        let stats = disk.stats_in(DIR);
        assert!(matches!(sb.write(&state(3)), Err(LogError::Stopped)));
        assert_eq!(disk.stats_in(DIR), stats, "a stopped superblock wrote");
        assert_eq!(held(&sb), (1, state(1)));
    }
}

#[test]
fn the_copy_an_open_takes_is_durable_before_the_other_is_written_over() {
    // At a crash, and at a failed sync, every write that was not synced is
    // lost.
    let disk = sim(8);
    disk.set_faults(Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    });
    let mut sb = open(&disk).unwrap();
    sb.write(&state(1)).unwrap();
    disk.fail_next_syncs(1);
    assert!(sb.write(&state(2)).is_err());
    drop(sb);
    // The process starts again and the machine did not stop: generation 2
    // reads back from the cache, though the disk does not have it.
    let mut sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (2, state(2)));
    // The next write goes over generation 1, and is lost too. Had the open
    // not made generation 2 durable, the crash would leave nothing newer
    // than generation 1, and the replica would go back on what it had read.
    disk.fail_next_syncs(1);
    assert!(sb.write(&state(3)).is_err());
    drop(sb);
    disk.crash();
    assert_eq!(held(&open(&disk).unwrap()), (2, state(2)));
}

/// Where a superblock stands when an open begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Start {
    /// At generation 3, laid out on the unit of its directory.
    OnTheUnit,
    /// The same, its two copies side by side in a file of 1024 bytes, as
    /// the file was first laid out.
    SideBySide,
    /// The same, laid out on units of 16 KiB, in a directory whose unit is
    /// 4 KiB.
    OnAnotherUnit,
    /// The same, its copy of generation 2 damaged.
    OneDamaged,
    /// At generation 2, and generation 3 read back from the cache after its
    /// sync failed: on the disk or not.
    NewestInTheCache,
}

const STARTS: [Start; 5] = [
    Start::OnTheUnit,
    Start::SideBySide,
    Start::OnAnotherUnit,
    Start::OneDamaged,
    Start::NewestInTheCache,
];

/// A disk whose superblock stands at `start`, the generation last given out
/// and a newer one an open may yet take.
fn build(
    start: Start,
    seed: u64,
) -> (
    SimDisk,
    (u64, SuperblockState),
    Option<(u64, SuperblockState)>,
) {
    let disk = sim(seed);
    if start == Start::OnAnotherUnit {
        disk.set_write_unit(4 * UNIT);
    }
    let mut sb = open(&disk).unwrap();
    sb.write(&state(1)).unwrap();
    sb.write(&state(2)).unwrap();
    if start == Start::NewestInTheCache {
        disk.fail_next_syncs(1);
        assert!(sb.write(&state(3)).is_err());
        return (disk, (2, state(2)), Some((3, state(3))));
    }
    sb.write(&state(3)).unwrap();
    drop(sb);
    match start {
        Start::SideBySide => {
            let bytes = file(&disk);
            let at = bytes.len() / 2;
            let mut side = bytes[..512].to_vec();
            side.extend_from_slice(&bytes[at..at + 512]);
            let dir = disk.dir(DIR);
            dir.remove(SUPERBLOCK_NAME).unwrap();
            let mut f = dir.create(SUPERBLOCK_NAME).unwrap();
            f.write_at(0, &side).unwrap();
            f.sync().unwrap();
            dir.sync().unwrap();
        }
        Start::OnAnotherUnit => {
            assert_eq!(file(&disk).len(), 8 * UNIT);
            disk.set_write_unit(UNIT);
        }
        // Generation 2 is in the first copy.
        Start::OneDamaged => assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 20, 1)),
        Start::OnTheUnit | Start::NewestInTheCache => {}
    }
    (disk, (3, state(3)), None)
}

#[test]
fn a_file_of_copies_side_by_side_or_on_another_unit_is_laid_out_on_the_unit_of_its_directory() {
    for start in [Start::SideBySide, Start::OnAnotherUnit] {
        let (disk, given, _) = build(start, 10);
        let before = file(&disk);
        let half = before.len() / 2;
        assert_ne!(half, UNIT, "{start:?}");
        let mut sb = open(&disk).unwrap();
        assert_eq!(held(&sb), given, "{start:?}");
        assert!(!sb.damaged_copy(), "{start:?}");
        let after = file(&disk);
        assert_eq!(after.len(), 2 * UNIT, "{start:?}");
        assert_eq!(after[..512], before[..512], "{start:?}: the first copy");
        assert_eq!(
            after[UNIT..UNIT + 512],
            before[half..half + 512],
            "{start:?}: the second copy"
        );
        assert!(
            after[512..UNIT]
                .iter()
                .chain(&after[UNIT + 512..])
                .all(|b| *b == 0),
            "{start:?}"
        );
        assert_eq!(
            disk.dir(DIR).list().unwrap(),
            vec![SUPERBLOCK_NAME.to_string()],
            "{start:?}"
        );
        assert_eq!(sb.write(&state(4)).unwrap(), 4, "{start:?}");
        assert_eq!(u64_at(&file(&disk), 8), 4, "{start:?}");
        drop(sb);
        disk.crash();
        assert_eq!(held(&open(&disk).unwrap()), (4, state(4)), "{start:?}");
    }
}

/// An open of a file laid out on the unit of its directory writes nothing,
/// so it needs no room on a full disk, and a superblock opened beside it
/// keeps its file: what it writes, the next open takes.
#[test]
fn an_open_on_the_unit_writes_nothing_and_needs_no_room() {
    for start in [Start::OnTheUnit, Start::OneDamaged] {
        let (disk, given, _) = build(start, 11);
        let before = file(&disk);
        disk.set_room(Some(0));
        let mut first = open(&disk).unwrap_or_else(|e| panic!("{start:?}: {e}"));
        let second = open(&disk).unwrap_or_else(|e| panic!("{start:?}: {e}"));
        assert_eq!(held(&first), given, "{start:?}");
        assert_eq!(held(&second), given, "{start:?}");
        assert_eq!(file(&disk), before, "{start:?}");
        drop(second);
        let next = first.write(&state(4)).unwrap();
        assert_eq!(next, given.0 + 1, "{start:?}");
        drop(first);
        disk.crash();
        assert_eq!(held(&open(&disk).unwrap()), (next, state(4)), "{start:?}");
    }
}

/// Every write makes an empty file, the mark (D516), so a directory that
/// refuses one would stop the superblock at its first write, which may
/// come long after the start. An open finds it instead, from every start,
/// and is refused with an error that names the superblock, leaving the
/// directory as it was; once the directory takes files again, the
/// superblock opens and goes on.
#[test]
fn an_open_in_a_directory_that_refuses_an_empty_file_is_refused_naming_the_superblock() {
    let starts = [
        None,
        Some(Start::OnTheUnit),
        Some(Start::OneDamaged),
        Some(Start::SideBySide),
    ];
    for start in starts {
        let (disk, given) = match start {
            None => (sim(13), None),
            Some(start) => {
                let (disk, given, _) = build(start, 13);
                (disk, Some(given))
            }
        };
        let before = names(&disk);
        disk.fail_next_creates_in(DIR, 1_000);
        for _ in 0..2 {
            match open(&disk) {
                Err(LogError::Io(e)) => {
                    let text = e.to_string();
                    assert!(text.contains("superblock"), "{start:?}: {e}");
                    assert!(text.contains("empty file"), "{start:?}: {e}");
                }
                Err(e) => panic!("{start:?}: refused for another reason: {e}"),
                Ok(sb) => panic!(
                    "{start:?}: opened at {:?} in a directory that refuses an empty file",
                    held(&sb)
                ),
            }
            assert_eq!(names(&disk), before, "{start:?}");
        }
        // The directory takes files again.
        disk.fail_next_creates_in(DIR, 0);
        let mut sb = open(&disk).unwrap_or_else(|e| panic!("{start:?}: {e}"));
        if let Some(given) = given {
            assert_eq!(held(&sb), given, "{start:?}");
        }
        let next = sb.write(&state(4)).unwrap();
        drop(sb);
        assert_eq!(names(&disk), [SUPERBLOCK_NAME], "{start:?}");
        disk.crash();
        assert_eq!(held(&open(&disk).unwrap()), (next, state(4)), "{start:?}");
    }
}

/// The names in the superblock's directory, in order.
fn names(disk: &SimDisk) -> Vec<String> {
    let mut names = disk.dir(DIR).list().unwrap();
    names.sort();
    names
}

/// A write whose sync fails leaves the mark beside the file, and the next
/// open makes the file anew, so that the copy it takes from the cache is on
/// the disk. On a full disk that open cannot, and it is refused, with an
/// error of a full disk that names the superblock, writing nothing and
/// leaving the mark: it never gives out a copy the disk may not hold. Once
/// there is room, the next open makes the file anew and goes on.
#[test]
fn an_open_after_a_write_whose_sync_failed_makes_the_file_anew_or_is_refused_until_there_is_room() {
    for full in [false, true] {
        let disk = sim(12);
        // At a crash, and at a failed sync, every write that was not synced
        // is lost.
        disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        });
        let mut sb = open(&disk).unwrap();
        sb.write(&state(1)).unwrap();
        assert_eq!(names(&disk), [SUPERBLOCK_NAME]);
        disk.fail_next_syncs(1);
        assert!(sb.write(&state(2)).is_err());
        drop(sb);
        assert_eq!(names(&disk), [SUPERBLOCK_NAME, SUPERBLOCK_MARK_NAME]);
        if full {
            disk.set_room(Some(0));
            for _ in 0..2 {
                match open(&disk) {
                    Err(LogError::Io(e)) => {
                        assert_eq!(e.kind(), std::io::ErrorKind::StorageFull, "{e}");
                        assert!(e.to_string().contains("superblock"), "{e}");
                    }
                    Err(e) => panic!("refused for another reason: {e}"),
                    Ok(sb) => panic!("opened on a full disk at {:?}", held(&sb)),
                }
                assert_eq!(names(&disk), [SUPERBLOCK_NAME, SUPERBLOCK_MARK_NAME]);
            }
            // Room is made.
            disk.set_room(None);
        }
        let sb = open(&disk).unwrap_or_else(|e| panic!("full {full}: {e}"));
        // Generation 2 reads back from the cache, and is on the disk now.
        assert_eq!(held(&sb), (2, state(2)), "full {full}");
        drop(sb);
        assert_eq!(names(&disk), [SUPERBLOCK_NAME], "full {full}");
        disk.crash();
        assert_eq!(held(&open(&disk).unwrap()), (2, state(2)), "full {full}");
        assert_eq!(names(&disk), [SUPERBLOCK_NAME], "full {full}");
    }
}

/// A first making of the file, with none there or one laid out otherwise,
/// needs room for it. On a full disk the open is refused, with an error of a
/// full disk that names the superblock, and gives out nothing; the file it
/// found stays as it was, and the mark is left, so that the next open makes
/// the file too. Where there is no file, no error says that a write of it
/// failed. Once there is room, the next open makes the file and goes on.
#[test]
fn a_first_making_of_the_superblock_on_a_full_disk_is_refused_until_there_is_room() {
    for start in [None, Some(Start::SideBySide), Some(Start::OnAnotherUnit)] {
        let (disk, given) = match start {
            None => (sim(14), (0, SuperblockState::default())),
            Some(start) => {
                let (disk, given, _) = build(start, 14);
                (disk, given)
            }
        };
        let before = start.map(|_| file(&disk));
        disk.set_room(Some(0));
        for _ in 0..2 {
            match open(&disk) {
                Err(LogError::Io(e)) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::StorageFull, "{start:?}: {e}");
                    let text = e.to_string();
                    assert!(text.contains("superblock"), "{start:?}: {e}");
                    assert!(text.contains("no room for it"), "{start:?}: {e}");
                    if start.is_none() {
                        assert!(text.contains("it must be made"), "{start:?}: {e}");
                        assert!(!text.contains("did not end"), "{start:?}: {e}");
                    }
                }
                Err(e) => panic!("{start:?}: refused for another reason: {e}"),
                Ok(sb) => panic!("{start:?}: opened on a full disk at {:?}", held(&sb)),
            }
            match &before {
                Some(before) => {
                    assert_eq!(&file(&disk), before, "{start:?}");
                    assert_eq!(
                        names(&disk),
                        [SUPERBLOCK_NAME, SUPERBLOCK_MARK_NAME],
                        "{start:?}"
                    );
                }
                None => assert_eq!(names(&disk), [SUPERBLOCK_MARK_NAME], "{start:?}"),
            }
        }
        // Room is made.
        disk.set_room(None);
        let mut sb = open(&disk).unwrap_or_else(|e| panic!("{start:?}: {e}"));
        assert_eq!(held(&sb), given, "{start:?}");
        assert_eq!(file(&disk).len(), 2 * UNIT, "{start:?}");
        assert_eq!(names(&disk), [SUPERBLOCK_NAME], "{start:?}");
        let next = sb.write(&state(4)).unwrap();
        assert_eq!(next, given.0 + 1, "{start:?}");
        drop(sb);
        disk.crash();
        assert_eq!(held(&open(&disk).unwrap()), (next, state(4)), "{start:?}");
    }
}

/// An open that makes the file, with none there or one laid out otherwise,
/// and whose sync of the directory fails, leaves the rename in doubt: the
/// disk may never hold it, though the cache shows the file on the unit. The
/// next open, with no crash between, makes the file again, so a generation
/// it then gives out outlasts a crash.
#[test]
fn a_making_whose_directory_sync_failed_is_made_again_by_the_next_open() {
    for start in [None, Some(Start::SideBySide), Some(Start::OnAnotherUnit)] {
        for seed in 0..8 {
            let what = format!("{start:?}, seed {seed}");
            let (disk, given) = match start {
                None => (sim(seed), (0, SuperblockState::default())),
                Some(start) => {
                    let (disk, given, _) = build(start, seed);
                    (disk, given)
                }
            };
            disk.fail_next_dir_syncs_in(DIR, 1);
            assert!(open(&disk).is_err(), "{what}");
            // The process goes on, opens again and writes.
            let mut sb = open(&disk).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(held(&sb), given, "{what}");
            let next = sb.write(&state(7)).unwrap();
            assert_eq!(next, given.0 + 1, "{what}");
            drop(sb);
            disk.crash();
            let sb = open(&disk).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(held(&sb), (next, state(7)), "{what}");
            drop(sb);
            assert_eq!(names(&disk), [SUPERBLOCK_NAME], "{what}");
        }
    }
}

/// A crash of the machine before each step of an open, or that step
/// failing, from each start, where a crash tears every write it finds not
/// yet synced: sector by sector with each sector it covers in part left as
/// noise, or in whole blocks with each block left as noise. The open after
/// it gives out the generation last given out, or the newer one in the
/// cache; an open that gave out a generation before the crash gives out
/// the same after it; a damaged copy is still reported; and the superblock
/// goes on.
#[test]
fn a_crash_or_a_failure_at_any_step_of_an_open_loses_no_generation_given_out() {
    let torn = [
        Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            crash_scramble: (1, 1),
            ..Faults::default()
        },
        Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            crash_tear_block: (1, 1),
            ..Faults::default()
        },
    ];
    let mut steps_seen = 0;
    for start in STARTS {
        for (way, faults) in torn.iter().enumerate() {
            for seed in 0..8 {
                let run = |what: &str| {
                    let (disk, given, newer) = build(start, seed);
                    disk.set_faults(faults.clone());
                    let what = format!("{start:?}, tear {way}, seed {seed}, {what}");
                    (disk, given, newer, what)
                };
                // The steps of an open.
                let (disk, _, _, _) = run("counting");
                let count = IoSteps::new();
                Superblock::open(count.wrap(disk.dir(DIR))).unwrap();
                let total = count.count();
                // On the unit with no mark, an empty file made and removed,
                // and the sync; else the file made again.
                let made = matches!(
                    start,
                    Start::SideBySide | Start::OnAnotherUnit | Start::NewestInTheCache
                );
                assert!(if made { total >= 5 } else { total == 3 }, "{total}");
                steps_seen = steps_seen.max(total);

                for step in 1..=total + 1 {
                    let (disk, given, newer, what) =
                        run(&format!("a crash at step {step} of {total}"));
                    let shown = if step <= total {
                        let crash = disk.clone();
                        let steps = IoSteps::crash_at(step, move || crash.crash());
                        assert!(
                            Superblock::open(steps.wrap(disk.dir(DIR))).is_err(),
                            "{what}"
                        );
                        assert!(steps.crashed(), "{what}");
                        None
                    } else {
                        let sb = open(&disk).unwrap();
                        let shown = held(&sb);
                        drop(sb);
                        disk.crash();
                        Some(shown)
                    };
                    after(&disk, given, newer, shown, start, &what);
                }
                for step in 1..=total {
                    let (disk, given, newer, what) =
                        run(&format!("step {step} of {total} failing"));
                    let steps = IoSteps::fail_at(step);
                    assert!(
                        Superblock::open(steps.wrap(disk.dir(DIR))).is_err(),
                        "{what}"
                    );
                    // The process goes on, and opens again.
                    let sb = open(&disk).unwrap_or_else(|e| panic!("{what}: {e}"));
                    let shown = held(&sb);
                    assert!(shown == given || Some(shown) == newer, "{what}: {shown:?}");
                    drop(sb);
                    disk.crash();
                    after(&disk, given, newer, Some(shown), start, &what);
                }
            }
        }
    }
    assert!(steps_seen >= 6, "{steps_seen}");
}

/// What an open finds after a crash in the sweep above, and that the
/// superblock goes on from there.
fn after(
    disk: &SimDisk,
    given: (u64, SuperblockState),
    newer: Option<(u64, SuperblockState)>,
    shown: Option<(u64, SuperblockState)>,
    start: Start,
    what: &str,
) {
    let mut sb = open(disk).unwrap_or_else(|e| panic!("{what}: {e}"));
    let got = held(&sb);
    assert!(
        got == given || Some(got) == newer,
        "{what}: the open gave out {got:?}, after {given:?}"
    );
    if let Some(shown) = shown {
        assert_eq!(
            got, shown,
            "{what}: an open gave out {shown:?} before the crash"
        );
    }
    if start != Start::NewestInTheCache {
        assert_eq!(sb.damaged_copy(), start == Start::OneDamaged, "{what}");
    }
    assert_eq!(file(disk).len(), 2 * UNIT, "{what}");
    assert_eq!(
        disk.dir(DIR).list().unwrap(),
        vec![SUPERBLOCK_NAME.to_string()],
        "{what}"
    );
    assert_eq!(sb.write(&state(9)).unwrap(), got.0 + 1, "{what}");
    drop(sb);
    disk.crash();
    assert_eq!(held(&open(disk).unwrap()), (got.0 + 1, state(9)), "{what}");
}

/// What one seed of the soak saw happen.
#[derive(Default)]
struct Seen {
    /// Opens that found a write that had failed on the disk after all.
    took_failed: u64,
    /// Opens that found the write that had failed lost, and went back to
    /// the generation given out before it.
    went_back: u64,
}

/// How a crash may tear a write, besides sector by sector.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Torn {
    BySector,
    Scrambled,
    InBlocks,
}

/// Opens, crashes, restarts, writes, failed writes and failed syncs, at
/// random. No open may give out an older generation than the last one an
/// open or a write gave out, and one it gives out that is newer must be one
/// whose write failed since. `torn` is how a crash may tear a write besides
/// sector by sector: none, a sector it covered only in part left as noise
/// ([`Faults::crash_scramble`]), or the write torn in whole blocks of 4 KiB,
/// some of them left as noise ([`Faults::crash_tear_block`]).
fn soak(seed: u64, steps: u64, torn: Torn) -> Seen {
    let disk = sim(seed);
    let mut rng = Rng::new(seed ^ 0x5b5b_5b5b);
    disk.set_faults(Faults {
        sync_fail: (rng.below(2), 16),
        write_fail: (rng.below(2), 16),
        crash_keep: (rng.below(4), 3),
        crash_tear: (rng.below(3), 2),
        crash_scramble: if torn == Torn::Scrambled {
            (1, 2)
        } else {
            (0, 1)
        },
        crash_tear_block: if torn == Torn::InBlocks {
            (1, 2)
        } else {
            (0, 1)
        },
        ..Faults::default()
    });
    let mut seen = Seen::default();
    let mut given: Option<(u64, SuperblockState)> = None;
    // Written since, with no success reported.
    let mut tried: Vec<(u64, SuperblockState)> = Vec::new();
    let mut sb: Option<Superblock> = None;
    let mut n = 0;
    for step in 0..steps {
        let at = format!("seed {seed}, step {step}");
        match rng.below(12) {
            0 => disk.fail_next_writes(1),
            1 => disk.fail_next_syncs(1),
            2 | 3 => {
                // The process stops, and maybe the machine.
                sb = None;
                if rng.chance(1, 2) {
                    disk.crash();
                }
            }
            _ => match &mut sb {
                None => match open(&disk) {
                    Ok(opened) => {
                        let got = held(&opened);
                        match given {
                            None => assert_eq!(got, (0, SuperblockState::default()), "{at}"),
                            Some(last) if got == last => {
                                seen.went_back += u64::from(!tried.is_empty());
                            }
                            Some(last) => {
                                assert!(
                                    tried.contains(&got),
                                    "{at}: the open gave out generation {} with {:?}, after \
                                     generation {} with {:?}, and no write since tried it",
                                    got.0,
                                    got.1,
                                    last.0,
                                    last.1
                                );
                                seen.took_failed += 1;
                            }
                        }
                        given = Some(got);
                        tried.clear();
                        sb = Some(opened);
                    }
                    // A failure injected into the open itself.
                    Err(LogError::Io(_)) => {}
                    Err(e) => panic!("{at}: {e}"),
                },
                Some(s) => {
                    n += 1;
                    let new = state(n);
                    let next = s.generation() + 1;
                    match s.write(&new) {
                        Ok(g) => {
                            assert_eq!(g, next, "{at}");
                            given = Some((g, new));
                            tried.clear();
                        }
                        Err(LogError::Io(_)) => tried.push((next, new)),
                        Err(LogError::Stopped) => {}
                        Err(e) => panic!("{at}: {e}"),
                    }
                }
            },
        }
    }
    seen
}

#[test]
fn no_crash_and_no_failed_write_or_sync_loses_the_last_generation_given_out() {
    let steps = number("ZR_SIM_STEPS").unwrap_or(300);
    let seeds: Vec<u64> = match number("ZR_SIM_SEED") {
        Some(seed) => vec![seed],
        None => (0..number("ZR_SIM_SEEDS").unwrap_or(500)).collect(),
    };
    let one = seeds.len() == 1;
    let mut total = Seen::default();
    for seed in seeds {
        let seen = soak(seed, steps, Torn::BySector);
        total.took_failed += seen.took_failed;
        total.went_back += seen.went_back;
    }
    if !one {
        // Both ways a failed write can turn out were met.
        assert!(total.took_failed > 0, "no failed write was found durable");
        assert!(total.went_back > 0, "no failed write was found lost");
    }
}

/// The same when a crash can leave as noise the sectors that a torn write
/// covered in part, with what else they held, as a drive that writes whole
/// sectors can: no write the superblock makes may take with it a copy that
/// an open would have taken. Seed 1 first, which once went back from the
/// vote of view 50 to that of view 49.
#[test]
fn no_crash_that_leaves_a_torn_sector_as_noise_loses_the_last_generation_given_out() {
    let steps = number("ZR_SIM_STEPS").unwrap_or(300);
    let seeds: Vec<u64> = match number("ZR_SIM_SEED") {
        Some(seed) => vec![seed],
        None => std::iter::once(1)
            .chain(0..number("ZR_SIM_SEEDS").unwrap_or(500))
            .collect(),
    };
    let one = seeds.len() == 1;
    let mut total = Seen::default();
    for seed in seeds {
        let seen = soak(seed, steps, Torn::Scrambled);
        total.took_failed += seen.took_failed;
        total.went_back += seen.went_back;
    }
    if !one {
        assert!(total.took_failed > 0, "no failed write was found durable");
        assert!(total.went_back > 0, "no failed write was found lost");
    }
}

/// The same when a crash can tear a write in whole blocks of 4 KiB and leave
/// a block as noise, with whatever else it held, as a drive with sectors of
/// 4 KiB can: a write of one copy may not take the other with it.
#[test]
fn no_crash_that_tears_a_write_in_whole_blocks_loses_the_last_generation_given_out() {
    let steps = number("ZR_SIM_STEPS").unwrap_or(300);
    let seeds: Vec<u64> = match number("ZR_SIM_SEED") {
        Some(seed) => vec![seed],
        None => (0..number("ZR_SIM_SEEDS").unwrap_or(500)).collect(),
    };
    let one = seeds.len() == 1;
    let mut total = Seen::default();
    for seed in seeds {
        let seen = soak(seed, steps, Torn::InBlocks);
        total.took_failed += seen.took_failed;
        total.went_back += seen.went_back;
    }
    if !one {
        assert!(total.took_failed > 0, "no failed write was found durable");
        assert!(total.went_back > 0, "no failed write was found lost");
    }
}

#[test]
fn an_open_says_whether_a_copy_was_not_whole() {
    let disk = sim(9);
    let mut sb = open(&disk).unwrap();
    // A new superblock's second copy is zeros.
    assert!(sb.damaged_copy());
    sb.write(&state(1)).unwrap();
    drop(sb);
    let mut sb = open(&disk).unwrap();
    assert!(!sb.damaged_copy());
    sb.write(&state(2)).unwrap();
    drop(sb);
    // Damage to the newer copy gives the older generation, and says so.
    assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 40, 0x04));
    let mut sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (1, state(1)));
    assert!(sb.damaged_copy());
    // So does damage to the older copy, though the newer one is taken.
    sb.write(&state(3)).unwrap();
    drop(sb);
    assert!(!open(&disk).unwrap().damaged_copy());
    let at = second(&disk) as u64;
    assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, at + 40, 0x04));
    let sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (2, state(3)));
    assert!(sb.damaged_copy());
}
