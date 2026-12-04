//! Power cuts at every call of the superblock's open, make and writes, the
//! calls each makes, in order, and a read that fails at open.

mod cut;

use std::sync::atomic::Ordering;

use zr_base::crc::{crc32c, crc32c_append};
use zr_core::{LogError, Lsn};
use zr_io::{Faults, SimClock, SimDisk};

use cut::{Cut, ways};
use zero_rs_wal::{SUPERBLOCK_NAME, Superblock, SuperblockState};

const DIR: &str = "replica";
const TWIN: &str = "superblock.1";
const COPY: usize = 12_288;
/// The disks of each way a crash can treat a write that was not synced.
const SEEDS: u64 = 4;

fn sim(seed: u64) -> SimDisk {
    SimDisk::new(seed, SimClock::new(0))
}

fn open(disk: &SimDisk) -> Result<Superblock, LogError> {
    Superblock::open(disk.dir(DIR))
}

/// A state of a replica that is not recovering, different for each `n`.
fn state(n: u64) -> SuperblockState {
    SuperblockState {
        cluster_id: 0x00c1_0057,
        partition: 3,
        view: n,
        voted_view: n + 1,
        commit_lsn: Lsn(n * 10),
        commit_chain_hash: n.wrapping_mul(0x9e37_79b9_7f4a_7c15),
        base: Lsn(n * 5),
        base_chain_hash: n.wrapping_mul(0xc2b2_ae3d_27d4_eb4f),
        recovering: false,
    }
}

fn committed(s: SuperblockState, at: u64) -> SuperblockState {
    SuperblockState {
        commit_lsn: Lsn(at),
        commit_chain_hash: at.wrapping_mul(0x2545_f491_4f6c_dd1d),
        ..s
    }
}

fn write(name: &str) -> String {
    format!("write {name} at 0, {COPY} bytes")
}

fn sync(name: &str) -> String {
    format!("sync {name}")
}

/// The generation and the state an open took, and the calls it made.
fn open_calls(disk: &SimDisk) -> (u64, SuperblockState, Vec<String>) {
    let cut = Cut::new(disk);
    let sb = Superblock::open(cut.dir(DIR)).unwrap();
    (sb.generation(), *sb.state(), cut.calls())
}

/// Writes `bytes` over the file `name`, durably.
fn put(disk: &SimDisk, name: &str, bytes: &[u8]) {
    let mut f = disk.dir(DIR).open(name).unwrap();
    f.write_at(0, bytes).unwrap();
    f.sync().unwrap();
}

/// `copy` as the copy of `generation`, sealed again.
fn relabelled(copy: &[u8], generation: u64) -> Vec<u8> {
    let mut b = copy.to_vec();
    b[8..16].copy_from_slice(&generation.to_le_bytes());
    let crc = crc32c_append(crc32c(&b[..4092]), &b[4096..]);
    b[4092..4096].copy_from_slice(&crc.to_le_bytes());
    b
}

#[test]
fn a_write_of_the_views_goes_to_both_copies_in_turn_each_synced_before_it_returns_and_one_of_the_commit_point_alone_to_one()
 {
    let disk = sim(1);
    let cut = Cut::new(&disk);
    let mut sb = Superblock::open(cut.dir(DIR)).unwrap();
    // The make: under another name, renamed once it is durable.
    assert_eq!(
        cut.calls(),
        [
            "create superblock.new".to_string(),
            write("superblock.new"),
            sync("superblock.new"),
            "rename superblock.new superblock".to_string(),
            "sync the directory".to_string(),
        ]
    );
    // From generation 0: the twin is made by the first half, generation 1.
    assert_eq!(sb.write(&state(2)).unwrap(), 2);
    assert_eq!(
        cut.calls(),
        [
            format!("create {TWIN}"),
            write(TWIN),
            sync(TWIN),
            "sync the directory".to_string(),
            write(SUPERBLOCK_NAME),
            sync(SUPERBLOCK_NAME),
        ]
    );
    // A vote: generation 3 into the twin, then 4 into the first file.
    let vote = SuperblockState {
        voted_view: 40,
        ..state(2)
    };
    assert_eq!(sb.write(&vote).unwrap(), 4);
    assert_eq!(
        cut.calls(),
        [
            write(TWIN),
            sync(TWIN),
            write(SUPERBLOCK_NAME),
            sync(SUPERBLOCK_NAME)
        ]
    );
    // A commit point alone: generation 5, into the older copy only.
    assert_eq!(sb.write(&committed(vote, 77)).unwrap(), 5);
    assert_eq!(cut.calls(), [write(TWIN), sync(TWIN)]);
    // A log view, a base and a mark: both, the older first.
    for (g, next) in [
        (7, SuperblockState { view: 41, ..vote }),
        (
            9,
            SuperblockState {
                base: Lsn(70),
                ..vote
            },
        ),
        (
            11,
            SuperblockState {
                recovering: true,
                ..vote
            },
        ),
    ] {
        assert_eq!(sb.write(&next).unwrap(), g);
        let (older, newer) = if g % 2 == 1 {
            (SUPERBLOCK_NAME, TWIN)
        } else {
            (TWIN, SUPERBLOCK_NAME)
        };
        assert_eq!(
            cut.calls(),
            [write(older), sync(older), write(newer), sync(newer)],
            "generation {g}"
        );
    }
}

#[test]
fn an_open_syncs_the_directory_before_its_first_write_and_writes_nothing_at_generation_0_or_at_the_last()
 {
    let dir = || "sync the directory".to_string();
    let first = SUPERBLOCK_NAME;
    // The twin holds the copy taken, `last()` at 5; the first file holds
    // `state(3)` at 4, or no copy.
    let rows = [
        // The other whole: the copy taken written again in place, then the
        // next generation into the other.
        (
            Other::Whole,
            6,
            vec![dir(), write(TWIN), sync(TWIN), write(first), sync(first)],
        ),
        // The other damaged: two generations, the other's first.
        (
            Other::Damaged,
            7,
            vec![dir(), write(first), sync(first), write(TWIN), sync(TWIN)],
        ),
        // The other missing: made, and its name synced, before the copy
        // taken is written over.
        (
            Other::Lost,
            7,
            vec![
                dir(),
                format!("create {first}"),
                write(first),
                sync(first),
                dir(),
                write(TWIN),
                sync(TWIN),
            ],
        ),
        // The other of another length: removed and made again.
        (
            Other::Short,
            7,
            vec![
                dir(),
                format!("remove {first}"),
                format!("create {first}"),
                write(first),
                sync(first),
                dir(),
                write(TWIN),
                sync(TWIN),
            ],
        ),
    ];
    for (other, generation, calls) in rows {
        assert_eq!(
            open_calls(&before_open(3, other)),
            (generation, last(), calls),
            "the first file {other:?}"
        );
    }
    // Generation 0: a superblock made again holds nothing to write again.
    let disk = sim(3);
    drop(open(&disk).unwrap());
    assert_eq!(
        open_calls(&disk),
        (0, SuperblockState::default(), Vec::new())
    );
    // Whole copies at the last two generations, and the one below the last
    // beside a damaged twin: the next generation would pass the last.
    let disk = before_open(3, Other::Whole);
    let copies = [first, TWIN].map(|name| disk.read_file(DIR, name).unwrap());
    put(&disk, first, &relabelled(&copies[0], u64::MAX - 1));
    put(&disk, TWIN, &relabelled(&copies[1], u64::MAX));
    assert_eq!(open_calls(&disk), (u64::MAX, last(), Vec::new()));
    assert!(disk.corrupt(DIR, TWIN, 100, 0x01));
    assert_eq!(open_calls(&disk), (u64::MAX - 1, state(3), Vec::new()));
}

#[test]
fn the_name_of_the_copy_an_open_takes_is_durable_before_the_other_is_written_over() {
    let disk = sim(9);
    let mut sb = open(&disk).unwrap();
    // The first write makes the twin, and the sync of its first half fails:
    // the write stops before the directory is synced.
    disk.fail_next_syncs(1);
    assert!(sb.write(&state(2)).is_err());
    drop(sb);
    assert!(
        !disk.durable_names(DIR).iter().any(|n| n == TWIN),
        "the twin is in its directory for good before any open"
    );
    // The process starts again and the machine did not stop: the twin, at
    // generation 1, reads back from the cache, and the open writes the first
    // file over. A crash that then forgot the twin and tore the first file
    // would leave no whole copy.
    let (generation, s, calls) = open_calls(&disk);
    assert_eq!((generation, s), (2, state(2)));
    let synced = calls.iter().position(|c| c == "sync the directory");
    let over = calls.iter().position(|c| *c == write(SUPERBLOCK_NAME));
    assert!(
        matches!((synced, over), (Some(s), Some(o)) if s < o),
        "the open wrote over the first file while the twin it took could still be forgotten: \
         {calls:?}"
    );
    assert!(
        disk.durable_names(DIR).iter().any(|n| n == TWIN),
        "the twin's name is not durable after the open"
    );
}

/// What the first file holds when an open begins.
#[derive(Clone, Copy, Debug)]
enum Other {
    Whole,
    Damaged,
    Lost,
    /// Of another length than a copy.
    Short,
}

/// The state the twin holds at generation 5: a commit point alone, written
/// after `state(3)`, which the first file holds at 4.
fn last() -> SuperblockState {
    committed(state(3), 900)
}

fn before_open(seed: u64, other: Other) -> SimDisk {
    let disk = sim(seed);
    let mut sb = open(&disk).unwrap();
    sb.write(&state(2)).unwrap();
    sb.write(&state(3)).unwrap();
    assert_eq!(sb.write(&last()).unwrap(), 5);
    drop(sb);
    match other {
        Other::Whole => {}
        Other::Damaged => assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 100, 0x01)),
        Other::Lost => {
            let dir = disk.dir(DIR);
            dir.remove(SUPERBLOCK_NAME).unwrap();
            dir.sync().unwrap();
        }
        Other::Short => {
            let mut f = disk.dir(DIR).open(SUPERBLOCK_NAME).unwrap();
            f.set_len(4096).unwrap();
            f.sync().unwrap();
        }
    }
    disk
}

/// The next open, with no cut, takes `last()` at a generation of 4 or more;
/// or, where `older` says so, `state(3)`, which differs from it only in the
/// commit point that nothing relies on.
fn takes_last(disk: &SimDisk, older: bool, what: &str) {
    match open(disk) {
        Ok(sb) => {
            let got = *sb.state();
            assert!(
                got == last() || (older && got == state(3)),
                "{what}: {got:?}"
            );
            assert!(
                sb.generation() >= 4,
                "{what}: generation {}",
                sb.generation()
            );
        }
        Err(e) => panic!("{what}: {e}"),
    }
}

#[test]
fn a_power_cut_at_any_point_of_an_open_leaves_a_whole_copy_holding_the_state_taken() {
    for (way, faults) in ways() {
        for other in [Other::Whole, Other::Damaged, Other::Lost] {
            for seed in 0..SEEDS {
                for k in 1.. {
                    let what = format!("{way}, the first file {other:?}, seed {seed}, cut {k}");
                    let disk = before_open(seed, other);
                    disk.set_faults(faults.clone());
                    let cut = Cut::new(&disk);
                    cut.left.store(k, Ordering::SeqCst);
                    let opened = Superblock::open(cut.dir(DIR));
                    if !cut.happened.load(Ordering::SeqCst) {
                        assert!(opened.is_ok(), "{what}");
                        assert!(k > 4, "{what}: an open of fewer than four calls");
                        break;
                    }
                    drop(opened);
                    // Beside a whole first file, the open first writes the
                    // twin again in place; torn by blocks, that can leave
                    // it not whole, and the first file holds the same views
                    // and an older commit point.
                    takes_last(&disk, matches!(other, Other::Whole), &what);
                }
            }
        }
    }
}

#[test]
fn an_open_whose_last_sync_failed_and_whose_next_open_is_cut_anywhere_keeps_the_state() {
    for (way, faults) in ways() {
        for other in [Other::Damaged, Other::Lost] {
            for seed in 0..SEEDS {
                for k in 1.. {
                    let what = format!("{way}, the first file {other:?}, seed {seed}, cut {k}");
                    let disk = before_open(seed, other);
                    disk.set_faults(faults.clone());
                    // The open's second sync fails: the one of the copy
                    // taken, written again at generation 7.
                    let failing = Cut::new(&disk);
                    failing.fail_sync.store(2, Ordering::SeqCst);
                    assert!(
                        matches!(Superblock::open(failing.dir(DIR)), Err(LogError::Io(_))),
                        "{what}"
                    );
                    // The process starts again, with the cache kept, and the
                    // next open is cut.
                    let cut = Cut::new(&disk);
                    cut.left.store(k, Ordering::SeqCst);
                    let opened = Superblock::open(cut.dir(DIR));
                    if !cut.happened.load(Ordering::SeqCst) {
                        assert!(opened.is_ok(), "{what}");
                        break;
                    }
                    drop(opened);
                    takes_last(&disk, false, &what);
                }
            }
        }
    }
}

/// A superblock whose first write made the twin and failed the sync of its
/// first half, so that it stopped before the directory was synced, under
/// `faults`. The process starts again with the cache kept: the twin, at
/// generation 1, reads back from it, and its name can still be forgotten.
fn stopped(seed: u64, faults: &Faults) -> SimDisk {
    let disk = sim(seed);
    let mut sb = open(&disk).unwrap();
    disk.set_faults(faults.clone());
    disk.fail_next_syncs(1);
    assert!(sb.write(&state(2)).is_err());
    disk
}

#[test]
fn a_power_cut_at_any_point_of_an_open_after_a_write_that_stopped_before_the_directory_sync_leaves_a_copy_to_take()
 {
    for (way, faults) in ways() {
        for seed in 0..SEEDS {
            for k in 1.. {
                let what = format!("{way}, seed {seed}, cut {k}");
                let disk = stopped(seed, &faults);
                let cut = Cut::new(&disk);
                cut.left.store(k, Ordering::SeqCst);
                let opened = Superblock::open(cut.dir(DIR));
                if !cut.happened.load(Ordering::SeqCst) {
                    let sb = opened.unwrap_or_else(|e| panic!("{what}: {e}"));
                    // The twin taken, written again, and the first file
                    // written over: no way passes by an open that wrote
                    // nothing.
                    assert_eq!(cut.calls().len(), 5, "{what}");
                    assert_eq!((sb.generation(), *sb.state()), (2, state(2)), "{what}");
                    drop(sb);
                    // The state an open gave out survives a crash.
                    disk.crash();
                    assert_eq!(open(&disk).unwrap().state(), &state(2), "{what}");
                    break;
                }
                drop(opened);
                // No write was reported done, so the state may be the one
                // made at generation 0 or the one the write tried; but the
                // next open finds a whole copy, and what it gives out
                // survives a crash.
                let given = match open(&disk) {
                    Ok(sb) => *sb.state(),
                    Err(e) => panic!("{what}: {e}"),
                };
                assert!(
                    given == SuperblockState::default() || given == state(2),
                    "{what}: {given:?}"
                );
                disk.crash();
                assert_eq!(open(&disk).unwrap().state(), &given, "{what}");
            }
        }
    }
}

#[test]
fn a_read_of_the_twin_that_fails_beside_a_whole_first_file_fails_the_open_and_nothing_is_written() {
    // The twin holds the newer copy, a commit point alone: taken for no
    // copy, it would be written over with the older state. A copy is read
    // in two reads, its first block and the rest, the first file's first.
    for read in [3, 4] {
        let what = format!("read {read}");
        let disk = before_open(5, Other::Whole);
        let files = |disk: &SimDisk| [SUPERBLOCK_NAME, TWIN].map(|name| disk.read_file(DIR, name));
        let before = files(&disk);
        let cut = Cut::new(&disk);
        cut.fail_read.store(read, Ordering::SeqCst);
        let opened = Superblock::open(cut.dir(DIR));
        assert!(matches!(opened, Err(LogError::Io(_))), "{what}");
        assert_eq!(cut.calls(), [format!("a failed read of {TWIN}")], "{what}");
        assert!(
            files(&disk) == before,
            "{what}: a failed read was taken for no copy"
        );
        // The next open reads it.
        takes_last(&disk, false, &what);
    }
}

#[test]
fn a_power_cut_at_any_point_of_making_a_superblock_leaves_it_absent_or_untrusted_at_generation_0() {
    for (way, faults) in ways() {
        // With no twin, and with a twin that holds no copy, which the make
        // leaves as it is.
        for zeros in [false, true] {
            for seed in 0..SEEDS {
                for k in 1.. {
                    let what = format!("{way}, a twin of zeros {zeros}, seed {seed}, cut {k}");
                    let disk = sim(seed);
                    let dir = disk.dir(DIR);
                    if zeros {
                        let mut f = dir.create(TWIN).unwrap();
                        f.write_at(0, &[0u8; COPY]).unwrap();
                        f.sync().unwrap();
                        dir.sync().unwrap();
                    }
                    disk.set_faults(faults.clone());
                    let cut = Cut::new(&disk);
                    cut.left.store(k, Ordering::SeqCst);
                    let opened = Superblock::open(cut.dir(DIR));
                    let happened = cut.happened.load(Ordering::SeqCst);
                    if !happened {
                        assert!(opened.is_ok(), "{what}");
                    }
                    drop(opened);
                    if let Some(b) = disk.read_file(DIR, SUPERBLOCK_NAME) {
                        assert_eq!(b.len(), COPY, "{what}");
                        assert_eq!(&b[8..16], &[0u8; 8], "{what}: not generation 0");
                    }
                    let sb = open(&disk).unwrap();
                    assert_eq!(
                        (sb.generation(), *sb.state()),
                        (0, SuperblockState::default()),
                        "{what}"
                    );
                    let mut names = disk.dir(DIR).list().unwrap();
                    names.sort();
                    let mut expect = vec![SUPERBLOCK_NAME.to_string()];
                    if zeros {
                        expect.push(TWIN.to_string());
                        assert_eq!(disk.read_file(DIR, TWIN), Some(vec![0u8; COPY]), "{what}");
                    }
                    assert_eq!(names, expect, "{what}");
                    if !happened {
                        break;
                    }
                }
            }
        }
    }
}

#[test]
fn each_row_of_the_crash_table_of_a_pair_and_of_a_single_write_takes_a_state_the_replica_may_act_on()
 {
    let relied = state(3);
    for (kind, next) in [
        ("a pair", state(5)),
        ("a single write", committed(state(3), 950)),
    ] {
        // A cut before, during and after each half, under each way.
        for (way, faults) in ways() {
            for seed in 0..SEEDS {
                for k in 1.. {
                    let what = format!("{kind}, {way}, seed {seed}, cut {k}");
                    let disk = sim(seed);
                    let cut = Cut::new(&disk);
                    let mut sb = Superblock::open(cut.dir(DIR)).unwrap();
                    sb.write(&state(2)).unwrap();
                    sb.write(&relied).unwrap();
                    disk.set_faults(faults.clone());
                    cut.left.store(k, Ordering::SeqCst);
                    let wrote = sb.write(&next);
                    let happened = cut.happened.load(Ordering::SeqCst);
                    drop(sb);
                    if !happened {
                        disk.crash();
                    }
                    let got = *open(&disk).unwrap().state();
                    if wrote.is_ok() {
                        assert_eq!(got, next, "{what}: the write was reported done");
                    } else {
                        assert!(got == relied || got == next, "{what}: {got:?}");
                    }
                    if !happened {
                        break;
                    }
                }
            }
        }
        // Each copy damaged at rest between the halves, and after the write.
        for copy in [SUPERBLOCK_NAME, TWIN] {
            for calls in [2, 4] {
                let what = format!("{kind}, {copy} damaged after {calls} calls");
                let disk = sim(9);
                let cut = Cut::new(&disk);
                let mut sb = Superblock::open(cut.dir(DIR)).unwrap();
                sb.write(&state(2)).unwrap();
                sb.write(&relied).unwrap();
                cut.left.store(calls, Ordering::SeqCst);
                let wrote = sb.write(&next);
                drop(sb);
                assert!(disk.corrupt(DIR, copy, 60, 0x08), "{what}");
                let got = *open(&disk).unwrap().state();
                if wrote.is_ok() && kind == "a pair" {
                    assert_eq!(got, next, "{what}");
                } else {
                    assert!(got == relied || got == next, "{what}: {got:?}");
                }
            }
        }
    }
}
