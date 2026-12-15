//! The superblock's format, trust, make, stepwise write, group area and
//! store's byte, on a simulated disk.

mod cut;

use std::io;
use std::sync::atomic::Ordering;

use zr_base::crc::{crc32c, crc32c_append};
use zr_core::{LogError, Lsn};
use zr_io::{Faults, SimClock, SimDisk};

use cut::{Cut, ways};
use zero_rs_wal::{
    GROUP_AREA_MAX, SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME, StoreKind, Superblock, SuperblockState,
};

const DIR: &str = "replica";
const COPY: usize = 12_288;

fn sim(seed: u64) -> SimDisk {
    SimDisk::new(seed, SimClock::new(0))
}

fn open(disk: &SimDisk) -> Result<Superblock, LogError> {
    Superblock::open(disk.dir(DIR))
}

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
        exposed: false,
        q_rec: 0,
        incarnation: 0,
        incarnation_at: 0,
        read_only_fence: Default::default(),
    }
}

fn committed(s: SuperblockState, at: u64) -> SuperblockState {
    SuperblockState {
        commit_lsn: Lsn(at),
        commit_chain_hash: at.wrapping_mul(0x2545_f491_4f6c_dd1d),
        ..s
    }
}

fn relied(s: &SuperblockState) -> SuperblockState {
    committed(*s, 0)
}

/// The state a new group's replica is formatted with.
fn formed() -> SuperblockState {
    SuperblockState {
        cluster_id: 0x00c1_0057,
        partition: 3,
        ..SuperblockState::default()
    }
}

fn name(copy: usize) -> &'static str {
    [SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME][copy]
}

fn bytes(disk: &SimDisk, copy: usize) -> Vec<u8> {
    disk.read_file(DIR, name(copy)).expect("the file exists")
}

fn seen(disk: &SimDisk) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    (
        disk.read_file(DIR, SUPERBLOCK_NAME),
        disk.read_file(DIR, SUPERBLOCK_TWIN_NAME),
    )
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("four bytes"))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
}

fn crc(b: &[u8]) -> u32 {
    crc32c_append(crc32c(&b[..4092]), &b[4096..])
}

/// Whether `b` is a whole copy of version 4.
fn whole(b: &[u8]) -> bool {
    b.len() == COPY && &b[..8] == b"ZRSUP\0\0\x04" && u32_at(b, 4092) == crc(b)
}

fn lose(disk: &SimDisk, name: &str) {
    let dir = disk.dir(DIR);
    dir.remove(name).unwrap();
    dir.sync().unwrap();
}

fn put(disk: &SimDisk, name: &str, bytes: &[u8]) {
    let dir = disk.dir(DIR);
    if dir.exists(name).unwrap() {
        dir.remove(name).unwrap();
    }
    let mut f = dir.create(name).unwrap();
    f.write_at(0, bytes).unwrap();
    f.sync().unwrap();
    dir.sync().unwrap();
}

/// The writes and syncs made in the directory since `before`.
fn counted(disk: &SimDisk, before: zr_io::SimStats) -> (u64, u64) {
    let now = disk.stats_in(DIR);
    (now.writes - before.writes, now.syncs - before.syncs)
}

/// Runs the steps of a write begun until it is done.
fn finish(sb: &mut Superblock) -> u64 {
    loop {
        if let Some(g) = sb.write_step().unwrap() {
            return g;
        }
    }
}

fn formatted(disk: &SimDisk) -> bool {
    Superblock::formatted(&*disk.dir(DIR)).unwrap()
}

#[test]
fn one_whole_copy_of_format_4_is_trusted_whether_the_other_was_torn_in_flight_or_damaged_at_rest() {
    // Torn in flight: a commit point alone, cut after its mark and its
    // write, before its sync.
    for (way, faults) in ways() {
        for seed in 0..8 {
            let what = format!("{way}, seed {seed}");
            let disk = sim(seed);
            let cut = Cut::new(&disk);
            let mut sb = Superblock::open(cut.dir(DIR)).unwrap();
            sb.write(&state(2)).unwrap();
            disk.set_faults(faults.clone());
            cut.left.store(2, Ordering::SeqCst);
            assert!(sb.write(&committed(state(2), 40)).is_err(), "{what}");
            drop(sb);
            let sb = open(&disk).unwrap();
            assert!(sb.trusted(), "{what}");
            assert_eq!(relied(sb.state()), relied(&state(2)), "{what}");
        }
    }
    // Damaged at rest, either copy, after a commit point alone.
    for copy in 0..2 {
        let disk = sim(9);
        let mut sb = open(&disk).unwrap();
        sb.write(&state(2)).unwrap();
        sb.write(&committed(state(2), 40)).unwrap();
        drop(sb);
        assert!(disk.corrupt(DIR, name(copy), 50, 0x02));
        let sb = open(&disk).unwrap();
        assert!(sb.trusted(), "{}", name(copy));
        assert!(sb.damaged_copy(), "{}", name(copy));
        assert_eq!(relied(sb.state()), relied(&state(2)), "{}", name(copy));
    }
}

#[test]
fn a_superblock_made_is_not_trusted_and_one_formatted_is() {
    let disk = sim(2);
    let sb = open(&disk).unwrap();
    assert!(!sb.trusted());
    assert_eq!(sb.generation(), 0);
    let disk = sim(3);
    let sb = Superblock::format(disk.dir(DIR), &formed(), StoreKind::BatchFiles).unwrap();
    assert!(sb.trusted());
    assert_eq!((sb.generation(), *sb.state()), (2, formed()));
    drop(sb);
    assert_eq!(u64_at(&bytes(&disk, 0), 8), 2);
    assert_eq!(u64_at(&bytes(&disk, 1), 8), 1);
    // Each copy holds what the other holds, so the open writes nothing.
    let sb = open(&disk).unwrap();
    assert!(sb.trusted());
    assert_eq!((sb.generation(), *sb.state()), (2, formed()));
    assert_eq!(u64_at(&bytes(&disk, 1), 8), 1);
}

#[test]
fn a_power_cut_at_any_point_of_a_format_leaves_a_store_not_formatted_or_trusted_at_view_0() {
    // The calls of a format, uncut.
    let disk = sim(4);
    let cut = Cut::new(&disk);
    drop(Superblock::format(cut.dir(DIR), &formed(), StoreKind::Segments).unwrap());
    let write = |name: &str| format!("write {name} at 0, {COPY} bytes");
    assert_eq!(
        cut.calls(),
        [
            "create superblock.unsynced".to_string(),
            "create superblock.1".to_string(),
            write("superblock.1"),
            "sync superblock.1".to_string(),
            "create superblock.new".to_string(),
            write("superblock.new"),
            "sync superblock.new".to_string(),
            "rename superblock.new superblock".to_string(),
            "sync the directory".to_string(),
            "remove superblock.unsynced".to_string(),
        ]
    );
    for (way, faults) in ways() {
        for seed in 0..8 {
            for k in 1.. {
                let what = format!("{way}, seed {seed}, cut {k}");
                let disk = sim(seed);
                disk.set_faults(faults.clone());
                let cut = Cut::new(&disk);
                cut.left.store(k, Ordering::SeqCst);
                let made = Superblock::format(cut.dir(DIR), &formed(), StoreKind::Segments);
                let happened = cut.happened.load(Ordering::SeqCst);
                if !happened {
                    assert!(made.is_ok(), "{what}");
                }
                drop(made);
                let sb = if formatted(&disk) {
                    open(&disk).unwrap()
                } else {
                    assert!(happened, "{what}: a format that returned left none");
                    Superblock::format(disk.dir(DIR), &formed(), StoreKind::Segments).unwrap()
                };
                assert!(sb.trusted(), "{what}");
                assert_eq!(sb.state(), &formed(), "{what}");
                assert_eq!(sb.store(), StoreKind::Segments, "{what}");
                if !happened {
                    break;
                }
            }
        }
    }
}

#[test]
fn a_store_is_formatted_when_its_first_name_exists_or_its_twin_holds_a_whole_copy() {
    let disk = sim(5);
    assert!(!formatted(&disk));
    drop(Superblock::format(disk.dir(DIR), &formed(), StoreKind::BatchFiles).unwrap());
    assert!(formatted(&disk));
    // The first name lost: the twin holds a whole copy.
    lose(&disk, SUPERBLOCK_NAME);
    assert!(formatted(&disk));
    let twin = bytes(&disk, 1);
    // A twin of a later version is formatted too.
    let mut later = twin.clone();
    later[7] = 5;
    let c = crc(&later);
    later[4092..4096].copy_from_slice(&c.to_le_bytes());
    put(&disk, SUPERBLOCK_TWIN_NAME, &later);
    assert!(formatted(&disk));
    // A twin that holds no whole copy is not.
    assert!(disk.corrupt(DIR, SUPERBLOCK_TWIN_NAME, 30, 0x01));
    assert!(!formatted(&disk));
    // The first name alone, whatever it holds, is.
    put(&disk, SUPERBLOCK_NAME, &[0u8; 100]);
    assert!(formatted(&disk));
}

#[test]
fn a_format_refuses_a_store_already_formatted() {
    let disk = sim(6);
    drop(Superblock::format(disk.dir(DIR), &formed(), StoreKind::BatchFiles).unwrap());
    for lost_first in [false, true] {
        if lost_first {
            lose(&disk, SUPERBLOCK_NAME);
        }
        let before = seen(&disk);
        match Superblock::format(disk.dir(DIR), &state(4), StoreKind::BatchFiles) {
            Err(LogError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => panic!("{e}"),
            Ok(_) => panic!("a formatted store was formatted again"),
        }
        assert!(seen(&disk) == before, "a refused format wrote");
    }
}

#[test]
fn a_write_made_step_by_step_makes_the_same_calls_as_one_made_at_once() {
    // From generation 0, a pair, a commit point alone, and a marked state.
    let cases: [(usize, SuperblockState); 4] = [
        (0, state(2)),
        (2, state(5)),
        (2, committed(state(3), 70)),
        (
            2,
            SuperblockState {
                recovering: true,
                ..state(3)
            },
        ),
    ];
    for (before, next) in cases {
        let setup = || {
            let disk = sim(7);
            let cut = Cut::new(&disk);
            let mut sb = Superblock::open(cut.dir(DIR)).unwrap();
            for n in 2..2 + before as u64 {
                sb.write(&state(n)).unwrap();
            }
            cut.calls();
            (disk, cut, sb)
        };
        let (disk, cut, mut sb) = setup();
        let g = sb.write(&next).unwrap();
        let at_once = (cut.calls(), g, seen(&disk));
        let (disk, cut, mut sb) = setup();
        sb.begin_write(&next, None).unwrap();
        assert!(cut.calls().is_empty(), "beginning a write made a call");
        let mut calls = Vec::new();
        let g = loop {
            let done = sb.write_step().unwrap();
            let made = cut.calls();
            assert_eq!(made.len(), 1, "a step made {made:?}");
            calls.extend(made);
            if let Some(g) = done {
                break g;
            }
        };
        assert!(
            (calls, g, seen(&disk)) == at_once,
            "{next:?} after {before} writes"
        );
        assert_eq!(*sb.state(), next);
    }
}

#[test]
fn a_single_lost_or_misplaced_write_of_either_half_never_yields_an_older_vote() {
    let lies = [
        Faults {
            lost_write: (1, 1),
            ..Faults::default()
        },
        Faults {
            misdirected_write: (1, 1),
            ..Faults::default()
        },
    ];
    for (l, lie) in lies.iter().enumerate() {
        for half in 0..2 {
            for seed in 0..8 {
                let what = format!("lie {l}, half {half}, seed {seed}");
                let disk = sim(seed);
                let mut sb = open(&disk).unwrap();
                sb.write(&state(2)).unwrap();
                sb.write(&state(3)).unwrap();
                let next = SuperblockState {
                    voted_view: 50,
                    ..state(3)
                };
                sb.begin_write(&next, None).unwrap();
                // The mark, a write and a sync for each half, and the
                // mark's removal: the lie is told at the half's sync.
                let mut step = 0;
                loop {
                    if step == 2 + 2 * half {
                        disk.set_faults(lie.clone());
                    }
                    let done = sb.write_step().unwrap();
                    disk.set_faults(Faults::default());
                    step += 1;
                    if done.is_some() {
                        break;
                    }
                }
                assert_eq!(step, 6, "{what}");
                drop(sb);
                disk.crash();
                assert_eq!(open(&disk).unwrap().state(), &next, "{what}");
            }
        }
    }
}

#[test]
fn a_write_that_changes_the_group_area_torn_at_any_block_or_sector_leaves_the_old_copy_the_new_one_or_none_whole()
 {
    let old_area = vec![0x11u8; 5000];
    let new_area = vec![0x22u8; GROUP_AREA_MAX];
    for (way, faults) in ways() {
        for half in 0..2 {
            for seed in 0..16 {
                let what = format!("{way}, half {half}, seed {seed}");
                let disk = sim(seed);
                let mut sb = Superblock::open_with_area(disk.dir(DIR)).unwrap();
                sb.begin_write(&state(2), Some(&old_area)).unwrap();
                let g = finish(&mut sb);
                sb.begin_write(&state(3), Some(&new_area)).unwrap();
                // After the mark, the first half is a write and a sync; the
                // half cut has its write made and not its sync.
                for _ in 0..2 + 2 * half {
                    assert_eq!(sb.write_step().unwrap(), None, "{what}");
                }
                drop(sb);
                disk.set_faults(faults.clone());
                disk.crash();
                let written = ((g + 1 + half as u64) % 2) as usize;
                let b = bytes(&disk, written);
                if whole(&b) {
                    let generation = u64_at(&b, 8);
                    let area = if generation == g + 1 + half as u64 {
                        &new_area
                    } else {
                        assert!(generation <= g, "{what}: generation {generation}");
                        &old_area
                    };
                    assert_eq!(u32_at(&b, 80) as usize, area.len(), "{what}");
                    assert_eq!(&b[4096..4096 + area.len()], &area[..], "{what}");
                }
                let sb = Superblock::open_with_area(disk.dir(DIR)).unwrap();
                let got = (*sb.state(), sb.area().to_vec());
                assert!(
                    got == (state(2), old_area.clone()) || got == (state(3), new_area.clone()),
                    "{what}: {:?} with an area of {} bytes",
                    got.0,
                    got.1.len()
                );
            }
        }
    }
}

#[test]
fn the_stores_byte_is_set_by_format_and_set_store_kept_by_every_other_write_and_a_value_above_1_stops_the_open()
 {
    // A make writes 0, where it means nothing.
    let disk = sim(8);
    let sb = open(&disk).unwrap();
    assert_eq!(sb.store(), StoreKind::BatchFiles);
    assert_eq!(bytes(&disk, 0)[28], 0);
    drop(sb);
    // A format writes it into both copies.
    let disk = sim(9);
    let mut sb = Superblock::format(disk.dir(DIR), &formed(), StoreKind::Segments).unwrap();
    assert_eq!(sb.store(), StoreKind::Segments);
    // Every other write keeps it.
    sb.write(&SuperblockState {
        view: 1,
        ..formed()
    })
    .unwrap();
    sb.write(&committed(
        SuperblockState {
            view: 1,
            ..formed()
        },
        9,
    ))
    .unwrap();
    for copy in 0..2 {
        assert_eq!(bytes(&disk, copy)[28], 1, "{}", name(copy));
    }
    drop(sb);
    let mut sb = open(&disk).unwrap();
    assert_eq!(sb.store(), StoreKind::Segments);
    // A write that sets it goes to both copies, even a commit point alone.
    sb.set_store(StoreKind::BatchFiles);
    let before = disk.stats_in(DIR);
    sb.write(&committed(*sb.state(), 10)).unwrap();
    assert_eq!(counted(&disk, before), (2, 2));
    assert_eq!(sb.store(), StoreKind::BatchFiles);
    for copy in 0..2 {
        assert_eq!(bytes(&disk, copy)[28], 0, "{}", name(copy));
    }
    drop(sb);
    // A value above 1 stops the open, with the area or without.
    let mut b = bytes(&disk, 1);
    b[28] = 2;
    let c = crc(&b);
    b[4092..4096].copy_from_slice(&c.to_le_bytes());
    put(&disk, SUPERBLOCK_TWIN_NAME, &b);
    for with_area in [false, true] {
        let opened = if with_area {
            Superblock::open_with_area(disk.dir(DIR))
        } else {
            open(&disk)
        };
        assert!(
            matches!(opened, Err(LogError::Io(ref e)) if e.kind() == io::ErrorKind::Unsupported),
            "with the area: {with_area}"
        );
    }
}

#[test]
fn a_group_area_goes_to_both_copies_is_kept_through_writes_without_one_and_opens_and_stops_open_but_not_open_with_area()
 {
    assert_eq!(GROUP_AREA_MAX, 8192);
    let area: Vec<u8> = (0..8026u32).map(|i| (i % 253) as u8 + 1).collect();
    let disk = sim(10);
    let mut sb = Superblock::open_with_area(disk.dir(DIR)).unwrap();
    assert!(sb.area().is_empty());
    sb.begin_write(&state(2), Some(&area)).unwrap();
    finish(&mut sb);
    let check = |disk: &SimDisk, what: &str| {
        for copy in 0..2 {
            let b = bytes(disk, copy);
            assert_eq!(
                u32_at(&b, 80) as usize,
                area.len(),
                "{what}, {}",
                name(copy)
            );
            assert_eq!(&b[4096..4096 + area.len()], &area[..], "{what}");
            assert!(b[4096 + area.len()..].iter().all(|x| *x == 0), "{what}");
        }
    };
    check(&disk, "the write given it");
    // A commit point alone, given no area: one copy, and the area kept.
    let before = disk.stats_in(DIR);
    sb.write(&committed(state(2), 30)).unwrap();
    assert_eq!(counted(&disk, before), (1, 1));
    check(&disk, "a commit point alone");
    // A write given an area goes to both, even a commit point alone.
    let before = disk.stats_in(DIR);
    sb.begin_write(&committed(state(2), 31), Some(&area))
        .unwrap();
    finish(&mut sb);
    assert_eq!(counted(&disk, before), (2, 2));
    assert_eq!(sb.area(), &area[..]);
    drop(sb);
    // `open` reads no area: it refuses one, and writes nothing.
    let before = seen(&disk);
    assert!(matches!(
        open(&disk),
        Err(LogError::Io(ref e)) if e.kind() == io::ErrorKind::Unsupported
    ));
    assert!(seen(&disk) == before, "an open that refused an area wrote");
    let mut sb = Superblock::open_with_area(disk.dir(DIR)).unwrap();
    assert_eq!(sb.area(), &area[..]);
    assert_eq!(sb.state(), &committed(state(2), 31));
    check(&disk, "an open");
    // An area longer than two blocks is refused, and nothing is written.
    let before = seen(&disk);
    let long = vec![1u8; GROUP_AREA_MAX + 1];
    assert!(matches!(
        sb.begin_write(&state(3), Some(&long)),
        Err(LogError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidInput
    ));
    assert!(seen(&disk) == before, "a refused area was written");
    // The superblock goes on, and an empty area clears it.
    sb.begin_write(&state(3), Some(&[])).unwrap();
    finish(&mut sb);
    drop(sb);
    let sb = open(&disk).unwrap();
    assert!(sb.area().is_empty());
    assert_eq!(sb.state(), &state(3));
}

#[test]
fn a_superblock_made_again_by_rename_is_untrusted_at_generation_0_and_a_whole_twin_is_kept() {
    // No whole copy.
    let disk = sim(11);
    let mut sb = open(&disk).unwrap();
    sb.write(&state(2)).unwrap();
    drop(sb);
    assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 20, 0x01));
    assert!(disk.corrupt(DIR, SUPERBLOCK_TWIN_NAME, 20, 0x01));
    assert!(matches!(open(&disk), Err(LogError::Corrupt { .. })));
    let mut sb = Superblock::remake(disk.dir(DIR)).unwrap();
    assert!(!sb.trusted());
    assert_eq!(
        (sb.generation(), *sb.state()),
        (0, SuperblockState::default())
    );
    let mut names = disk.dir(DIR).list().unwrap();
    names.sort();
    assert_eq!(names, [SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME]);
    // Its first write goes to both copies.
    let before = disk.stats_in(DIR);
    sb.write(&committed(SuperblockState::default(), 5)).unwrap();
    assert_eq!(counted(&disk, before), (2, 2));
    drop(sb);
    assert!(open(&disk).unwrap().trusted());
    // A whole twin is taken, not made over.
    let disk = sim(12);
    let mut sb = open(&disk).unwrap();
    sb.write(&state(2)).unwrap();
    drop(sb);
    assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 20, 0x01));
    let sb = Superblock::remake(disk.dir(DIR)).unwrap();
    assert!(sb.trusted());
    assert_eq!(sb.state(), &state(2));
}

#[test]
fn the_area_carried_for_later_fields_is_kept_through_a_remake_of_a_whole_copy_and_a_write_given_a_group_area()
 {
    let carried: Vec<u8> = (0..2044u32).map(|i| (i % 251) as u8 + 1).collect();
    let kept = |disk: &SimDisk, what: &str| {
        for copy in 0..2 {
            assert_eq!(
                &bytes(disk, copy)[2048..4092],
                &carried[..],
                "{what}, {}",
                name(copy)
            );
        }
    };
    let disk = sim(27);
    let mut sb = open(&disk).unwrap();
    sb.write(&state(2)).unwrap();
    drop(sb);
    for copy in 0..2 {
        let mut b = bytes(&disk, copy);
        b[2048..4092].copy_from_slice(&carried);
        let c = crc(&b);
        b[4092..4096].copy_from_slice(&c.to_le_bytes());
        put(&disk, name(copy), &b);
    }
    // A remake takes a whole copy and makes nothing over it.
    let mut sb = Superblock::remake(disk.dir(DIR)).unwrap();
    assert!(sb.trusted());
    assert_eq!(sb.state(), &state(2));
    kept(&disk, "the remake");
    // A write given a group area, which only an open that reads one takes.
    let area = vec![0xa5; 300];
    sb.begin_write(&state(3), Some(&area)).unwrap();
    finish(&mut sb);
    drop(sb);
    disk.crash();
    let sb = Superblock::open_with_area(disk.dir(DIR)).unwrap();
    assert_eq!((sb.state(), sb.area()), (&state(3), &area[..]));
    drop(sb);
    kept(&disk, "the write given a group area");
}

/// A write of one copy leaves the other as it is, so an open writes the
/// state it takes over the other copy when that one lacks any of what the
/// copy taken holds but the commit point: a field relied on, the store's
/// byte, the group area or the carried bytes. Damage to the copy taken then
/// gives all of it back from the other. Beside a copy that differs in the
/// commit point alone, it writes nothing.
#[test]
fn an_open_writes_over_the_other_copy_when_it_lacks_the_store_the_group_area_or_the_carried_bytes_of_the_copy_taken()
 {
    let area = [7u8, 8, 9];
    for lacks in [
        "the store's byte",
        "the group area",
        "the carried bytes",
        "nothing",
    ] {
        let disk = sim(28);
        let mut sb = open(&disk).unwrap();
        // Generation 1 in the twin, 2 in the first file.
        sb.write(&state(2)).unwrap();
        drop(sb);
        // The copy of generation 2 holds a newer commit point, and what the
        // twin lacks.
        let mut b = bytes(&disk, 0);
        b[48..56].copy_from_slice(&700u64.to_le_bytes());
        match lacks {
            "the store's byte" => b[28] = 1,
            "the group area" => {
                b[80..84].copy_from_slice(&(area.len() as u32).to_le_bytes());
                b[4096..4096 + area.len()].copy_from_slice(&area);
            }
            "the carried bytes" => b[2048..2060].fill(0x3c),
            _ => {}
        }
        let c = crc(&b);
        b[4092..4096].copy_from_slice(&c.to_le_bytes());
        put(&disk, SUPERBLOCK_NAME, &b);
        let twin = bytes(&disk, 1);
        let sb = Superblock::open_with_area(disk.dir(DIR)).unwrap();
        let taken = (*sb.state(), sb.store(), sb.area().to_vec());
        let newer = SuperblockState {
            commit_lsn: Lsn(700),
            ..state(2)
        };
        assert_eq!(taken.0, newer, "{lacks}");
        assert_eq!(relied(&taken.0), relied(&state(2)), "{lacks}");
        if lacks == "nothing" {
            assert_eq!(sb.generation(), 2);
            assert_eq!(
                bytes(&disk, 1),
                twin,
                "the open wrote over a copy that held the same"
            );
            continue;
        }
        // The twin holds what the copy taken holds, at generation 3.
        assert_eq!(sb.generation(), 3, "{lacks}");
        let mut want = b.clone();
        want[8..16].copy_from_slice(&3u64.to_le_bytes());
        let c = crc(&want);
        want[4092..4096].copy_from_slice(&c.to_le_bytes());
        assert_eq!(bytes(&disk, 1), want, "{lacks}");
        drop(sb);
        // Damage to the copy taken gives it all back from the twin, and the
        // open writes it over the damaged copy at generation 4.
        assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 40, 0x01));
        let sb = Superblock::open_with_area(disk.dir(DIR)).unwrap();
        assert_eq!(sb.generation(), 4, "{lacks}");
        assert_eq!(
            (*sb.state(), sb.store(), sb.area().to_vec()),
            taken,
            "{lacks}"
        );
        drop(sb);
        assert_eq!(&bytes(&disk, 0)[2048..4092], &b[2048..4092], "{lacks}");
    }
}
