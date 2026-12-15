//! The superblock on a simulated disk: two files of one copy each, written
//! in turn, crashes and failed writes and syncs at every step, damage, and
//! the files it refuses.

use std::io;

use zr_base::Rng;
use zr_base::crc::{crc32c, crc32c_append};
use zr_core::{LogError, Lsn};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::stores::IoSteps;

use zero_rs_wal::{SUPERBLOCK_MARK_NAME, SUPERBLOCK_NAME, StoreKind, Superblock, SuperblockState};

const DIR: &str = "replica";
/// The file of the odd generations.
const TWIN: &str = "superblock.1";
/// The write unit of a simulated disk, unless a test sets another.
const UNIT: usize = 4096;
/// The length of a copy, and of each file in a directory whose unit is
/// 4 KiB or less.
const COPY: usize = 12_288;
/// Where the checksum lies, and where the group area begins.
const CRC_AT: usize = 4092;
const AREA_AT: usize = 4096;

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
        exposed: false,
        q_rec: 0,
        incarnation: 0,
        incarnation_at: 0,
        read_only_fence: Default::default(),
    }
}

/// `s` with another commit point.
fn committed(s: SuperblockState, at: u64) -> SuperblockState {
    SuperblockState {
        commit_lsn: Lsn(at),
        commit_chain_hash: at.wrapping_mul(0x2545_f491_4f6c_dd1d),
        ..s
    }
}

/// The fields of `s` that a replica relies on: all but the commit point.
fn relied(s: &SuperblockState) -> SuperblockState {
    committed(*s, 0)
}

fn held(sb: &Superblock) -> (u64, SuperblockState) {
    (sb.generation(), *sb.state())
}

/// The file of copy `copy`: of the even generations, then of the odd.
fn name(copy: usize) -> &'static str {
    [SUPERBLOCK_NAME, TWIN][copy]
}

fn file(disk: &SimDisk, copy: usize) -> Option<Vec<u8>> {
    disk.read_file(DIR, name(copy))
}

fn bytes(disk: &SimDisk, copy: usize) -> Vec<u8> {
    file(disk, copy).expect("the file exists")
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("four bytes"))
}

/// The checksum of a copy: every byte of its file but the checksum's own.
fn crc(b: &[u8]) -> u32 {
    crc32c_append(crc32c(&b[..CRC_AT]), &b[AREA_AT..])
}

fn reseal(b: &mut [u8]) {
    let c = crc(b);
    b[CRC_AT..AREA_AT].copy_from_slice(&c.to_le_bytes());
}

/// The file of a copy of format 4 at `generation` holding `s`, made by hand
/// from the layout: the store's byte 0, no group area, and nothing in the
/// areas for later fields.
fn v4(generation: u64, s: &SuperblockState) -> Vec<u8> {
    let mut b = vec![0u8; COPY];
    b[0..8].copy_from_slice(b"ZRSUP\0\0\x04");
    b[8..16].copy_from_slice(&generation.to_le_bytes());
    b[16..24].copy_from_slice(&s.cluster_id.to_le_bytes());
    b[24..28].copy_from_slice(&s.partition.to_le_bytes());
    b[29] = u8::from(s.recovering) | (u8::from(s.exposed) << 1);
    b[30] = s.q_rec;
    b[32..40].copy_from_slice(&s.view.to_le_bytes());
    b[40..48].copy_from_slice(&s.voted_view.to_le_bytes());
    b[48..56].copy_from_slice(&s.commit_lsn.0.to_le_bytes());
    b[56..64].copy_from_slice(&s.commit_chain_hash.to_le_bytes());
    b[64..72].copy_from_slice(&s.base.0.to_le_bytes());
    b[72..80].copy_from_slice(&s.base_chain_hash.to_le_bytes());
    b[84..88].copy_from_slice(&s.incarnation.to_le_bytes());
    b[88..96].copy_from_slice(&s.incarnation_at.to_le_bytes());
    reseal(&mut b);
    b
}

/// A copy of format `format`, 1 to 3, as the 512-byte copies of the file of
/// those formats were laid out.
fn old_copy(format: u8, generation: u64, s: &SuperblockState) -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[0..8].copy_from_slice(b"ZRSUP\0\0\x01");
    b[7] = format;
    b[8..16].copy_from_slice(&generation.to_le_bytes());
    b[16..24].copy_from_slice(&s.cluster_id.to_le_bytes());
    b[24..28].copy_from_slice(&s.partition.to_le_bytes());
    b[32..40].copy_from_slice(&s.view.to_le_bytes());
    b[40..48].copy_from_slice(&s.voted_view.to_le_bytes());
    b[48..56].copy_from_slice(&s.commit_lsn.0.to_le_bytes());
    b[56..64].copy_from_slice(&s.commit_chain_hash.to_le_bytes());
    if format > 1 {
        b[64..72].copy_from_slice(&s.base.0.to_le_bytes());
        b[72..80].copy_from_slice(&s.base_chain_hash.to_le_bytes());
    }
    let c = crc32c(&b[..508]);
    b[508..].copy_from_slice(&c.to_le_bytes());
    b
}

/// Puts `bytes` durably as the file `name`, in place of what it held.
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

/// Removes the file `name`, durably.
fn lose(disk: &SimDisk, name: &str) {
    let dir = disk.dir(DIR);
    dir.remove(name).unwrap();
    dir.sync().unwrap();
}

/// What the directory holds: each file's bytes, and the names.
type Snapshot = (Option<Vec<u8>>, Option<Vec<u8>>, Vec<String>);

fn snapshot(disk: &SimDisk) -> Snapshot {
    (file(disk, 0), file(disk, 1), names(disk))
}

/// Opens the superblock twice, and checks that each open is refused as
/// what this build does not read and leaves the directory as it was.
/// Returns what the refusal said.
fn refused(disk: &SimDisk, what: &str) -> String {
    let before = snapshot(disk);
    let mut said = String::new();
    for _ in 0..2 {
        match open(disk) {
            Err(LogError::Io(e)) if e.kind() == io::ErrorKind::Unsupported => said = e.to_string(),
            Err(e) => panic!("{what}: {e}"),
            Ok(sb) => panic!("{what}: taken at generation {}", sb.generation()),
        }
        assert!(
            snapshot(disk) == before,
            "{what}: an open that was refused wrote"
        );
    }
    said
}

fn number(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|text| text.parse().ok())
}

/// A disk whose superblock holds `s` at generation 2 after one write of
/// both copies: generation 1 in the twin and 2 in the first file.
fn written(seed: u64, s: &SuperblockState) -> SimDisk {
    let disk = sim(seed);
    let mut sb = open(&disk).unwrap();
    assert_eq!(sb.write(s).unwrap(), 2);
    disk
}

/// Opens the superblock after a crash, and checks that it holds `s` at
/// generation `g`, that of the copy written last. A crash may bring back
/// the mark of the last write, made and removed with no sync of the
/// directory after, and an open that finds it writes the state it takes
/// over the other copy at the next generation.
fn reopened(disk: &SimDisk, g: u64, s: &SuperblockState, what: &str) -> Superblock {
    let marked = names(disk).iter().any(|n| n == SUPERBLOCK_MARK_NAME);
    let sb = open(disk).unwrap_or_else(|e| panic!("{what}: {e}"));
    let g = if marked && g > 0 && g < u64::MAX {
        g + 1
    } else {
        g
    };
    assert_eq!(held(&sb), (g, *s), "{what}: the mark found {marked}");
    sb
}

#[test]
fn a_new_superblock_is_at_generation_0_and_holds_zeros() {
    let disk = sim(1);
    let sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (0, SuperblockState::default()));
    let b = bytes(&disk, 0);
    assert_eq!(b.len(), COPY);
    assert_eq!(&b[..8], b"ZRSUP\0\0\x04");
    assert_eq!(u64_at(&b, 8), 0);
    assert_eq!(b, v4(0, &SuperblockState::default()));
    // The file of the odd generations is made by the first write.
    assert_eq!(names(&disk), [SUPERBLOCK_NAME]);
    drop(sb);
    disk.crash();
    let sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (0, SuperblockState::default()));
}

#[test]
fn each_write_goes_over_the_older_copy_and_outlasts_a_crash() {
    let disk = sim(2);
    let mut sb = open(&disk).unwrap();
    for n in 1..=6 {
        let g = sb.generation();
        // The views change at each write: it goes to both copies in turn,
        // the older first, each in its own file.
        assert_eq!(sb.write(&state(n)).unwrap(), g + 2, "write {n}");
        assert_eq!(held(&sb), (g + 2, state(n)));
        for generation in [g + 1, g + 2] {
            let copy = (generation % 2) as usize;
            assert_eq!(bytes(&disk, copy), v4(generation, &state(n)), "write {n}");
        }
        drop(sb);
        disk.crash();
        sb = reopened(&disk, g + 2, &state(n), &format!("write {n}"));
    }
}

#[test]
fn a_newer_copy_with_any_bit_flipped_gives_way_to_the_older_one() {
    for at in 0..COPY {
        let disk = sim(3);
        let mut sb = open(&disk).unwrap();
        sb.write(&state(2)).unwrap();
        // Generation 3, of a commit point alone, is in the twin.
        assert_eq!(sb.write(&committed(state(2), 900)).unwrap(), 3);
        drop(sb);
        assert!(disk.corrupt(DIR, TWIN, at as u64, 1 << (at % 8)));
        let mut sb = open(&disk).unwrap();
        // Generation 2 is taken, and its state written over the damaged
        // copy at 3.
        assert_eq!(held(&sb), (3, state(2)), "byte {at}");
        assert!(sb.damaged_copy(), "byte {at}");
        assert_eq!(bytes(&disk, 1), v4(3, &state(2)), "byte {at}");
        assert_eq!(sb.write(&state(7)).unwrap(), 5);
        drop(sb);
        disk.crash();
        drop(reopened(&disk, 5, &state(7), &format!("byte {at}")));
    }
}

#[test]
fn a_newer_copy_torn_at_any_byte_gives_way_to_the_older_one() {
    // A write that failed part of the way left the first `n` bytes of the
    // new copy over the old one in its file: within a sector, which a crash
    // alone does not do.
    let disk = sim(4);
    let mut sb = open(&disk).unwrap();
    sb.write(&state(2)).unwrap();
    let old = bytes(&disk, 1);
    let first = bytes(&disk, 0);
    let newest = committed(state(2), 50);
    assert_eq!(sb.write(&newest).unwrap(), 3);
    let new = bytes(&disk, 1);
    drop(sb);
    assert_eq!(
        (u64_at(&old, 8), u64_at(&first, 8), u64_at(&new, 8)),
        (1, 2, 3)
    );
    for n in 0..=COPY {
        let mut torn = new[..n].to_vec();
        torn.extend_from_slice(&old[n..]);
        put(&disk, SUPERBLOCK_NAME, &first);
        put(&disk, TWIN, &torn);
        let sb = open(&disk).unwrap();
        // Whole, the new copy is taken. Torn only where the two copies
        // agree, the old one is whole, and generation 2 is taken beside it.
        // Torn anywhere else, it is no copy: generation 2 is taken, and its
        // state written over it at 3.
        let expect = if torn == new {
            ((3, newest), false)
        } else if torn == old {
            ((2, state(2)), false)
        } else {
            ((3, state(2)), true)
        };
        assert_eq!(
            (held(&sb), sb.damaged_copy()),
            expect,
            "the first {n} bytes written"
        );
    }
}

#[test]
fn two_damaged_copies_are_reported_and_not_guessed_at() {
    let disk = written(5, &state(1));
    assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 20, 4));
    assert!(disk.corrupt(DIR, TWIN, 5000, 1));
    let before = snapshot(&disk);
    for _ in 0..2 {
        match open(&disk) {
            Err(LogError::Corrupt { detail, .. }) => {
                assert!(detail.contains("both copies"), "{detail}")
            }
            Err(e) => panic!("{e}"),
            Ok(sb) => panic!("generation {} taken from damaged copies", sb.generation()),
        }
        assert!(snapshot(&disk) == before, "an open that failed wrote");
    }
}

#[test]
fn a_superblock_at_the_last_generation_takes_no_write_and_keeps_its_state() {
    // Found by fuzzing: a sound copy at generation u64::MAX, which no number
    // of writes reaches. The next write was numbered by adding one, which
    // overflowed; without overflow checks it went to the first copy as
    // generation 0 and was reported done, and the next open passed over it.
    let disk = written(9, &state(1));
    put(&disk, TWIN, &v4(u64::MAX, &state(1)));
    let mut sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (u64::MAX, state(1)));
    let before = snapshot(&disk);
    for s in [state(2), committed(state(1), 7)] {
        match sb.write(&s) {
            Err(LogError::Corrupt { detail, .. }) => {
                assert!(detail.contains("last generation"), "{detail}")
            }
            Err(e) => panic!("{e}"),
            Ok(g) => panic!("a write after the last generation took generation {g}"),
        }
        assert_eq!(held(&sb), (u64::MAX, state(1)));
        assert!(snapshot(&disk) == before, "a write that was refused wrote");
    }
    drop(sb);
    disk.crash();
    assert_eq!(held(&open(&disk).unwrap()), (u64::MAX, state(1)));
}

#[test]
fn a_superblock_file_that_is_not_two_copies_long_or_holds_only_zeros_is_reported() {
    // A file of one of the lengths of a copy, a copy rounded up to a unit of
    // 4 KiB to 64 KiB, is read, and holds no whole copy here; any other
    // length is not read.
    let lengths = [
        0usize,
        1,
        511,
        512,
        1023,
        1024,
        1025,
        2048,
        UNIT,
        2 * UNIT,
        COPY - 1,
        COPY,
        COPY + 1,
        16_384,
        24_576,
        32_768,
        65_536,
    ];
    for len in lengths.into_iter().chain([1 << 17, 1 << 18]) {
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
                names(&disk),
                [SUPERBLOCK_NAME],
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
        // The first write went to both copies, at generations 1 and 2.
        assert_eq!(held(&sb), (2, state(1)));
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
    // The first half of the next write fails at its sync.
    disk.fail_next_syncs(1);
    assert!(sb.write(&state(2)).is_err());
    drop(sb);
    // The process starts again and the machine did not stop: generation 3
    // reads back from the cache, though the disk does not have it. The open
    // makes its file anew, then the other at generation 4.
    let mut sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (4, state(2)));
    // The next write goes over the copy the open took, and is lost too:
    // what the open gave out is on the disk, and the crash leaves it.
    disk.fail_next_syncs(1);
    assert!(sb.write(&state(3)).is_err());
    drop(sb);
    disk.crash();
    drop(reopened(&disk, 4, &state(2), "after the crash"));
}

/// Where a superblock stands when an open begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Start {
    /// At generation 6, both files of the length of their directory's unit.
    OnTheUnit,
    /// A file of format 3, its two copies side by side in 1024 bytes, as
    /// the file was first laid out.
    SideBySide,
    /// A file of format 3 laid out on units of 16 KiB, in a directory whose
    /// unit is 4 KiB: 32,768 bytes, a length a file of format 4 has too.
    OnAnotherUnit,
    /// At generation 6, its copy of generation 5 damaged.
    OneDamaged,
    /// At generation 4, and generation 5 read back from the cache after its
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

impl Start {
    /// What an open from this start gives out, with no crash and no failure:
    /// the copy it takes, at its generation, or at the next one when the
    /// open writes its state over the other copy.
    fn opens_at(
        self,
        given: (u64, SuperblockState),
        newer: Option<(u64, SuperblockState)>,
    ) -> (u64, SuperblockState) {
        match (self, newer) {
            (Start::OneDamaged, _) => (given.0 + 1, given.1),
            (_, Some(newer)) => (newer.0 + 1, newer.1),
            _ => given,
        }
    }
}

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
    if let Start::SideBySide | Start::OnAnotherUnit = start {
        let half = if start == Start::SideBySide {
            512
        } else {
            4 * UNIT
        };
        let mut old = vec![0u8; 2 * half];
        old[..512].copy_from_slice(&old_copy(3, 2, &state(2)));
        old[half..half + 512].copy_from_slice(&old_copy(3, 3, &state(3)));
        put(&disk, SUPERBLOCK_NAME, &old);
        return (disk, (3, state(3)), None);
    }
    let mut sb = open(&disk).unwrap();
    sb.write(&state(1)).unwrap();
    sb.write(&state(2)).unwrap();
    if start == Start::NewestInTheCache {
        disk.fail_next_syncs(1);
        assert!(sb.write(&state(3)).is_err());
        return (disk, (4, state(2)), Some((5, state(3))));
    }
    assert_eq!(sb.write(&state(3)).unwrap(), 6);
    drop(sb);
    if start == Start::OneDamaged {
        // Generation 5 is in the twin.
        assert!(disk.corrupt(DIR, TWIN, 20, 1));
    }
    (disk, (6, state(3)), None)
}

/// This build reads no file of formats 1 to 3, and no release holds one of
/// format 3 laid out other than on the unit of its directory: a file of
/// copies side by side, or one laid out on another unit, stops the open as
/// unsupported, naming the superblock, and is left byte for byte, with
/// nothing made beside it, at every open.
#[test]
fn a_file_of_copies_side_by_side_or_on_another_unit_stops_the_open_and_is_left_as_it_was() {
    for start in [Start::SideBySide, Start::OnAnotherUnit] {
        let (disk, _, _) = build(start, 10);
        let before = bytes(&disk, 0);
        assert_eq!(&before[..8], b"ZRSUP\0\0\x03", "{start:?}");
        let listed = names(&disk);
        for _ in 0..2 {
            match open(&disk) {
                Err(LogError::Io(e)) => {
                    assert_eq!(e.kind(), io::ErrorKind::Unsupported, "{start:?}: {e}");
                    assert!(e.to_string().contains("superblock"), "{start:?}: {e}");
                }
                Err(e) => panic!("{start:?}: refused for another reason: {e}"),
                Ok(sb) => panic!("{start:?}: opened at {:?}", held(&sb)),
            }
            assert_eq!(bytes(&disk, 0), before, "{start:?}");
            assert_eq!(names(&disk), listed, "{start:?}");
        }
        disk.crash();
        assert_eq!(bytes(&disk, 0), before, "{start:?}");
    }
}

/// An open on the unit writes nothing over the copy it takes, and nothing
/// at all beside a whole copy that holds the same but the commit point, so
/// it needs no room on a full disk. Beside a damaged copy, it writes the
/// state it takes over it in place, which needs no room either. A
/// superblock opened beside it keeps its files: what it writes, the next
/// open takes.
#[test]
fn an_open_on_the_unit_writes_nothing_and_needs_no_room() {
    for start in [Start::OnTheUnit, Start::OneDamaged] {
        let (disk, given, newer) = build(start, 11);
        let opens = start.opens_at(given, newer);
        let before = bytes(&disk, 0);
        disk.set_room(Some(0));
        let mut first = open(&disk).unwrap_or_else(|e| panic!("{start:?}: {e}"));
        let second = open(&disk).unwrap_or_else(|e| panic!("{start:?}: {e}"));
        assert_eq!(held(&first), opens, "{start:?}");
        assert_eq!(held(&second), opens, "{start:?}");
        assert_eq!(bytes(&disk, 0), before, "{start:?}");
        let twin = if start == Start::OneDamaged { 7 } else { 5 };
        assert_eq!(bytes(&disk, 1), v4(twin, &state(3)), "{start:?}");
        drop(second);
        let next = first.write(&state(4)).unwrap();
        assert_eq!(next, opens.0 + 2, "{start:?}");
        drop(first);
        disk.crash();
        drop(reopened(&disk, next, &state(4), &format!("{start:?}")));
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
    let starts = [None, Some(Start::OnTheUnit), Some(Start::OneDamaged)];
    for start in starts {
        let (disk, opens) = match start {
            None => (sim(13), (0, SuperblockState::default())),
            Some(start) => {
                let (disk, given, newer) = build(start, 13);
                (disk, start.opens_at(given, newer))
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
        assert_eq!(held(&sb), opens, "{start:?}");
        let next = sb.write(&state(4)).unwrap();
        drop(sb);
        assert_eq!(names(&disk), [SUPERBLOCK_NAME, TWIN], "{start:?}");
        disk.crash();
        drop(reopened(&disk, next, &state(4), &format!("{start:?}")));
    }
}

/// The names in the superblock's directory, in order.
fn names(disk: &SimDisk) -> Vec<String> {
    let mut names = disk.dir(DIR).list().unwrap();
    names.sort();
    names
}

/// A write whose sync fails leaves the mark beside the files, and the next
/// open makes both files anew, so that the copy it takes from the cache is
/// on the disk. On a full disk that open cannot, and it is refused, with an
/// error of a full disk that names the superblock, writing nothing and
/// leaving the mark: it never gives out a copy the disk may not hold. Once
/// there is room, the next open makes the files anew and goes on.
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
        assert_eq!(names(&disk), [SUPERBLOCK_NAME, TWIN]);
        disk.fail_next_syncs(1);
        assert!(sb.write(&state(2)).is_err());
        drop(sb);
        let marked = [SUPERBLOCK_NAME, TWIN, SUPERBLOCK_MARK_NAME];
        assert_eq!(names(&disk), marked);
        if full {
            disk.set_room(Some(0));
            for _ in 0..2 {
                match open(&disk) {
                    Err(LogError::Io(e)) => {
                        assert_eq!(e.kind(), io::ErrorKind::StorageFull, "{e}");
                        assert!(e.to_string().contains("superblock"), "{e}");
                    }
                    Err(e) => panic!("refused for another reason: {e}"),
                    Ok(sb) => panic!("opened on a full disk at {:?}", held(&sb)),
                }
                assert_eq!(names(&disk), marked);
            }
            // Room is made.
            disk.set_room(None);
        }
        let sb = open(&disk).unwrap_or_else(|e| panic!("full {full}: {e}"));
        // Generation 3 reads back from the cache, and is on the disk now,
        // with its state at generation 4 in the other file.
        assert_eq!(held(&sb), (4, state(2)), "full {full}");
        drop(sb);
        assert_eq!(names(&disk), [SUPERBLOCK_NAME, TWIN], "full {full}");
        disk.crash();
        drop(reopened(&disk, 4, &state(2), &format!("full {full}")));
        assert_eq!(names(&disk), [SUPERBLOCK_NAME, TWIN], "full {full}");
    }
}

/// A first making of the file, with none there, needs room for it. On a full
/// disk the open is refused, with an error of a full disk that names the
/// superblock, and gives out nothing; the mark is left, so that the next open
/// makes the file too. Where there is no file, no error says that a write of
/// it failed. Once there is room, the next open makes the file and goes on.
#[test]
fn a_first_making_of_the_superblock_on_a_full_disk_is_refused_until_there_is_room() {
    let disk = sim(14);
    disk.set_room(Some(0));
    for _ in 0..2 {
        match open(&disk) {
            Err(LogError::Io(e)) => {
                assert_eq!(e.kind(), io::ErrorKind::StorageFull, "{e}");
                let text = e.to_string();
                assert!(text.contains("superblock"), "{e}");
                assert!(text.contains("no room for it"), "{e}");
                assert!(text.contains("it must be made"), "{e}");
                assert!(!text.contains("did not end"), "{e}");
            }
            Err(e) => panic!("refused for another reason: {e}"),
            Ok(sb) => panic!("opened on a full disk at {:?}", held(&sb)),
        }
        assert_eq!(names(&disk), [SUPERBLOCK_MARK_NAME]);
    }
    // Room is made.
    disk.set_room(None);
    let mut sb = open(&disk).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(held(&sb), (0, SuperblockState::default()));
    assert_eq!(bytes(&disk, 0).len(), COPY);
    assert_eq!(names(&disk), [SUPERBLOCK_NAME]);
    let next = sb.write(&state(4)).unwrap();
    assert_eq!(next, 2);
    drop(sb);
    disk.crash();
    drop(reopened(&disk, next, &state(4), "after the crash"));
}

/// An open that makes a file, with none there or after a write whose sync
/// failed, and whose sync of the directory fails, leaves the rename in
/// doubt: the disk may never hold it, though the cache shows the file. The
/// next open, with no crash between, makes the files again, so a generation
/// it then gives out outlasts a crash.
#[test]
fn a_making_whose_directory_sync_failed_is_made_again_by_the_next_open() {
    for start in [None, Some(Start::NewestInTheCache)] {
        for seed in 0..8 {
            let what = format!("{start:?}, seed {seed}");
            let (disk, opens) = match start {
                None => (sim(seed), (0, SuperblockState::default())),
                Some(start) => {
                    // The open takes the newer generation from the cache.
                    let (disk, given, newer) = build(start, seed);
                    (disk, start.opens_at(given, newer))
                }
            };
            disk.fail_next_dir_syncs_in(DIR, 1);
            assert!(open(&disk).is_err(), "{what}");
            // The process goes on, opens again and writes.
            let mut sb = open(&disk).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(held(&sb), opens, "{what}");
            let next = sb.write(&state(7)).unwrap();
            assert_eq!(next, opens.0 + 2, "{what}");
            drop(sb);
            disk.crash();
            drop(reopened(&disk, next, &state(7), &what));
            assert_eq!(names(&disk), [SUPERBLOCK_NAME, TWIN], "{what}");
        }
    }
}

/// A crash of the machine before each step of an open, or that step
/// failing, from each start, where a crash tears every write it finds not
/// yet synced: sector by sector with each sector it covers in part left as
/// noise, or in whole blocks with each block left as noise. The open after
/// it gives out the state last given out, or the newer one in the cache,
/// at no lower a generation; an open that gave out a state before the
/// crash gives out the same after it; and the superblock goes on.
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
    // A file of format 3 stops the open, which writes nothing.
    let starts = STARTS
        .into_iter()
        .filter(|s| !matches!(s, Start::SideBySide | Start::OnAnotherUnit));
    for start in starts {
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
                // With no mark, beside a whole copy that holds the same, an
                // empty file made and removed and the syncs of the directory
                // and of the copy taken; beside a damaged copy, the mark,
                // those syncs, the write over it and its sync, and the mark
                // removed; with the mark, each file made anew, and the mark
                // removed.
                let want = match start {
                    Start::OnTheUnit => 4,
                    Start::OneDamaged => 6,
                    _ => 13,
                };
                assert_eq!(total, want, "{start:?}");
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
                    assert!(kept(shown, given, newer), "{what}: {shown:?}");
                    drop(sb);
                    disk.crash();
                    after(&disk, given, newer, Some(shown), start, &what);
                }
            }
        }
    }
    assert!(steps_seen >= 13, "{steps_seen}");
}

/// Whether an open that gave out `got` lost nothing: it gave out the state
/// given out last, at its generation or a later one, or the newer state an
/// open may yet take, likewise.
fn kept(
    got: (u64, SuperblockState),
    given: (u64, SuperblockState),
    newer: Option<(u64, SuperblockState)>,
) -> bool {
    let from = |w: (u64, SuperblockState)| got.1 == w.1 && got.0 >= w.0;
    from(given) || newer.is_some_and(from)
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
        kept(got, given, newer),
        "{what}: the open gave out {got:?}, after {given:?}"
    );
    if let Some(shown) = shown {
        // The copy that open took, or its state over the other copy at the
        // next generation: the crash may bring back the mark that open
        // removed.
        assert!(
            got.1 == shown.1 && (got.0 == shown.0 || got.0 == shown.0 + 1),
            "{what}: an open gave out {shown:?} before the crash, and {got:?} after it"
        );
    }
    // Nothing is written over a copy beside one that holds the same.
    if start == Start::OnTheUnit {
        assert!(!sb.damaged_copy(), "{what}");
    }
    for copy in 0..2 {
        assert_eq!(bytes(disk, copy).len(), COPY, "{what}");
    }
    assert_eq!(names(disk), [SUPERBLOCK_NAME, TWIN], "{what}");
    let next = sb.write(&state(9)).unwrap();
    assert_eq!(next, got.0 + 2, "{what}");
    drop(sb);
    disk.crash();
    drop(reopened(disk, next, &state(9), what));
}

/// What one seed of the soak saw happen.
#[derive(Default)]
struct Seen {
    /// Opens that found a write that had failed on the disk after all.
    took_failed: u64,
    /// Opens that found the write that had failed lost, and went back to
    /// the state given out before it.
    went_back: u64,
    /// Bytes damaged at rest.
    damaged: u64,
    /// Opens that found no whole copy, after a damage at rest: the seed
    /// ends there.
    no_whole: u64,
}

impl Seen {
    fn add(&mut self, other: &Seen) {
        self.took_failed += other.took_failed;
        self.went_back += other.went_back;
        self.damaged += other.damaged;
        self.no_whole += other.no_whole;
    }
}

/// How a crash may tear a write, besides sector by sector.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Torn {
    BySector,
    Scrambled,
    InBlocks,
}

/// What a replica relies on in what the soak gave out, each the state less
/// the commit point and its hash: the last given out, every one given out
/// by the view voted in, and those of the writes tried since the last.
#[derive(Default)]
struct Relied {
    last: Option<SuperblockState>,
    by_vote: std::collections::BTreeMap<u64, SuperblockState>,
    tried: Vec<SuperblockState>,
}

impl Relied {
    /// Checks a state given out, by an open or else by a write, and keeps
    /// it.
    fn given(&mut self, s: &SuperblockState, by_open: bool, at: &str) {
        let r = relied(s);
        if let (true, Some(last)) = (by_open, self.last) {
            assert!(
                r == last || self.tried.contains(&r),
                "{at}: the open gave out {r:?} after {last:?}, and no write since tried it"
            );
        }
        if let Some((&highest, _)) = self.by_vote.last_key_value() {
            assert!(
                r.voted_view >= highest,
                "{at}: the vote of view {} given out after that of view {highest}",
                r.voted_view
            );
        }
        let voted = *self.by_vote.entry(r.voted_view).or_insert(r);
        assert!(
            voted == r,
            "{at}: two states given out with the vote of view {}: {voted:?} and {r:?}",
            r.voted_view
        );
        self.last = Some(r);
        self.tried.clear();
    }
}

/// What a soak of one seed did, step by step, printed if it panics.
struct Trail(Option<Vec<String>>);

impl Trail {
    fn push(&mut self, make: impl FnOnce() -> String) {
        if let Some(lines) = &mut self.0 {
            lines.push(make());
        }
    }
}

impl Drop for Trail {
    fn drop(&mut self) {
        if let (Some(lines), true) = (&self.0, std::thread::panicking()) {
            eprintln!("{}", lines.join("\n"));
        }
    }
}

/// The files of the superblock as the cache holds them: missing (`-`), the
/// generation of a copy (`!` when it is not whole) or a length; `?` when the
/// name is not durable.
fn look(disk: &SimDisk) -> String {
    let durable = disk.durable_names(DIR);
    [
        SUPERBLOCK_NAME,
        TWIN,
        SUPERBLOCK_MARK_NAME,
        "superblock.new",
    ]
    .iter()
    .map(|n| {
        let held = match disk.read_file(DIR, n) {
            None => "-".to_string(),
            Some(b) if b.len() >= COPY => {
                let whole = crc(&b) == u32_at(&b, CRC_AT);
                format!("g{}{}", u64_at(&b, 8), if whole { "" } else { "!" })
            }
            Some(b) => format!("{} bytes", b.len()),
        };
        let named = if durable.iter().any(|d| d == n) {
            ""
        } else {
            "?"
        };
        format!("{n} {held}{named}")
    })
    .collect::<Vec<_>>()
    .join(", ")
}

/// Opens, crashes of the process or of the machine, writes of a vote and
/// of a commit point alone, and failures of every call the superblock
/// makes, at random: a write, a sync, a sync of the directory, the making,
/// removal or renaming of a file, and a disk found full, until room is
/// made. While the process is stopped, a byte of one file may be damaged at
/// rest, at most once between two opens that succeed.
///
/// A vote raises the view voted in by one over the one held, with every
/// other field new, as a replica's would: after an open that went back, the
/// next vote is in the view of the write that failed, with other fields. A
/// commit point alone changes that and its hash only.
///
/// What a replica relies on, the state less the commit point and its hash,
/// never goes back: an open gives out the last given out, by an open or a
/// write, or that of a write tried since; no two given out hold a vote in
/// one view and differ; no vote given out is in a lower view than one given
/// out before. With no damage at rest since the last open that succeeded,
/// the whole state given out is the last or one tried since, at no lower a
/// generation; an open may give out the same at a higher generation, as it
/// writes the state it takes over the other copy. An open finds no whole
/// copy only after a damage at rest since the last open that succeeded, and
/// the seed ends there.
///
/// `torn` is how a crash may tear a write besides sector by sector: none,
/// a sector it covered only in part left as noise
/// ([`Faults::crash_scramble`]), or the write torn in whole blocks of
/// 4 KiB, some of them left as noise ([`Faults::crash_tear_block`]).
///
/// With `trace`, a panic prints every step: what it did, the calls an open
/// or a write made, and the files after it.
fn soak(seed: u64, steps: u64, torn: Torn, trace: bool) -> Seen {
    let mut trail = Trail(trace.then(Vec::new));
    let disk = sim(seed);
    let mut rng = Rng::new(seed ^ 0x5b5b_5b5b);
    disk.set_faults(Faults {
        sync_fail: (rng.below(2), 16),
        write_fail: (rng.below(2), 16),
        dir_sync_fail: (rng.below(2), 16),
        create_fail: (rng.below(2), 16),
        remove_fail: (rng.below(2), 16),
        rename_fail: (rng.below(2), 16),
        full: (rng.below(2), 32),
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
    let mut relied_on = Relied::default();
    // Written since, with no success reported.
    let mut tried: Vec<SuperblockState> = Vec::new();
    // Damage at rest since the last open that succeeded.
    let mut damaged = false;
    let mut sb: Option<Superblock> = None;
    let mut n = 0;
    // The calls of the last open, and of the writes since.
    let mut calls = IoSteps::new();
    for step in 0..steps {
        let at = format!("seed {seed}, step {step}");
        match rng.below(12) {
            0 => {
                disk.fail_next_writes(1);
                trail.push(|| line(step, "the next write fails", &calls, usize::MAX, &disk));
            }
            1 => {
                disk.fail_next_syncs(1);
                trail.push(|| line(step, "the next sync fails", &calls, usize::MAX, &disk));
            }
            2 | 3 => {
                // The process stops, and maybe the machine.
                sb = None;
                let mut did = "stop".to_string();
                if rng.chance(1, 2) {
                    disk.crash();
                    did += ", crash";
                }
                if rng.chance(1, 2) {
                    disk.set_room(None);
                    did += ", room";
                }
                if !damaged && rng.chance(1, 4) {
                    let name = name(rng.below(2) as usize);
                    let len = disk.read_file(DIR, name).map_or(0, |b| b.len() as u64);
                    if len > 0 {
                        let mask = 1u8 << rng.below(8);
                        let offset = rng.below(len);
                        damaged = disk.corrupt(DIR, name, offset, mask);
                        seen.damaged += u64::from(damaged);
                        did += &format!(", damage {name} at {offset}: {damaged}");
                    }
                }
                trail.push(|| line(step, &did, &calls, usize::MAX, &disk));
            }
            _ if sb.is_none() => {
                calls = IoSteps::new();
                let opened = if trace {
                    Superblock::open(calls.wrap(disk.dir(DIR)))
                } else {
                    open(&disk)
                };
                trail.push(|| {
                    let did = match &opened {
                        Ok(o) => format!("open: generation {}, {:?}", o.generation(), o.state()),
                        Err(e) => format!("open: {e}"),
                    };
                    line(step, &did, &calls, 0, &disk)
                });
                match opened {
                    Ok(opened) => {
                        let got = held(&opened);
                        relied_on.given(&got.1, true, &at);
                        match given {
                            None => assert_eq!(got, (0, SuperblockState::default()), "{at}"),
                            Some(_) if damaged => {}
                            Some(last) => {
                                assert!(
                                    got.0 >= last.0,
                                    "{at}: generation {} after {}",
                                    got.0,
                                    last.0
                                );
                                if got.1 == last.1 {
                                    seen.went_back += u64::from(!tried.is_empty());
                                } else {
                                    assert!(
                                        tried.contains(&got.1),
                                        "{at}: the open gave out generation {} with {:?}, \
                                         after generation {} with {:?}, and no write since \
                                         tried it",
                                        got.0,
                                        got.1,
                                        last.0,
                                        last.1
                                    );
                                    seen.took_failed += 1;
                                }
                            }
                        }
                        given = Some(got);
                        tried.clear();
                        damaged = false;
                        sb = Some(opened);
                    }
                    Err(LogError::Corrupt { detail, .. }) => {
                        assert!(
                            damaged,
                            "{at}: no whole copy, and no damage at rest since the last open: \
                             {detail}"
                        );
                        seen.no_whole += 1;
                        return seen;
                    }
                    // A failure injected into the open itself.
                    Err(LogError::Io(e)) => assert!(
                        e.kind() != io::ErrorKind::Unsupported,
                        "{at}: the open refused what it wrote: {e}"
                    ),
                    Err(e) => panic!("{at}: {e}"),
                }
            }
            _ => {
                let s = sb.as_mut().expect("open");
                n += 1;
                let held = *s.state();
                // A commit point alone, now and then, or a vote.
                let new = if n % 4 == 0 {
                    committed(held, n)
                } else {
                    SuperblockState {
                        voted_view: held.voted_view + 1,
                        ..state(n)
                    }
                };
                let before = s.generation();
                let from = calls.count() as usize;
                let wrote = s.write(&new);
                trail.push(|| {
                    let did = format!("write of view {} voted: {wrote:?}", new.voted_view);
                    line(step, &did, &calls, from, &disk)
                });
                match wrote {
                    Ok(g) => {
                        assert!(
                            g == before + 1 || g == before + 2,
                            "{at}: generation {g} after {before}"
                        );
                        relied_on.given(&new, false, &at);
                        given = Some((g, new));
                        tried.clear();
                    }
                    Err(LogError::Io(_)) => {
                        tried.push(new);
                        relied_on.tried.push(relied(&new));
                    }
                    Err(LogError::Stopped) => {}
                    Err(e) => panic!("{at}: {e}"),
                }
            }
        }
    }
    seen
}

/// A line of a trail: the step, what it did, the calls of an open or a
/// write from call `from` on, and the files after it.
fn line(step: u64, did: &str, calls: &IoSteps, from: usize, disk: &SimDisk) -> String {
    let made = calls.trace();
    format!(
        "{step}: {did}; calls {:?}; {}",
        &made[from.min(made.len())..],
        look(disk)
    )
}

/// Runs the soak on each of `seeds`. With more than one, both ways a failed
/// write can turn out, and a damage at rest, were met. With one, a panic
/// prints every step.
fn soaks(seeds: &[u64], steps: u64, torn: Torn) {
    let mut total = Seen::default();
    for &seed in seeds {
        total.add(&soak(seed, steps, torn, seeds.len() == 1));
    }
    if seeds.len() > 1 {
        assert!(total.took_failed > 0, "no failed write was found durable");
        assert!(total.went_back > 0, "no failed write was found lost");
        assert!(total.damaged > 0, "no damage at rest was drawn");
    }
}

#[test]
fn no_crash_and_no_failed_write_or_sync_loses_the_last_generation_given_out() {
    let steps = number("ZR_SIM_STEPS").unwrap_or(300);
    let seeds: Vec<u64> = match number("ZR_SIM_SEED") {
        Some(seed) => vec![seed],
        None => (0..number("ZR_SIM_SEEDS").unwrap_or(500)).collect(),
    };
    soaks(&seeds, steps, Torn::BySector);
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
    soaks(&seeds, steps, Torn::Scrambled);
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
    soaks(&seeds, steps, Torn::InBlocks);
}

#[test]
fn an_open_says_whether_a_copy_was_not_whole() {
    let disk = sim(9);
    let mut sb = open(&disk).unwrap();
    // A new superblock has no twin yet.
    assert!(sb.damaged_copy());
    sb.write(&state(2)).unwrap();
    drop(sb);
    let mut sb = open(&disk).unwrap();
    assert!(!sb.damaged_copy());
    assert_eq!(sb.write(&state(3)).unwrap(), 4);
    drop(sb);
    // Damage to the newer copy gives the older one, which holds the same
    // state, and says so; the open writes that state over the damaged copy.
    assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 40, 0x04));
    let sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (4, state(3)));
    assert!(sb.damaged_copy());
    drop(sb);
    assert!(!open(&disk).unwrap().damaged_copy());
    // So does damage to the older copy, though the newer one is taken.
    assert!(disk.corrupt(DIR, TWIN, 5000, 0x04));
    let sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (5, state(3)));
    assert!(sb.damaged_copy());
}

#[test]
fn a_superblock_made_again_stays_at_generation_0_and_writes_nothing_after_any_number_of_opens() {
    let disk = sim(14);
    drop(open(&disk).unwrap());
    let made = snapshot(&disk);
    for n in 0..6 {
        let stats = disk.stats_in(DIR);
        let sb = open(&disk).unwrap();
        assert_eq!(held(&sb), (0, SuperblockState::default()), "open {n}");
        assert!(sb.damaged_copy(), "open {n}");
        assert_eq!(disk.stats_in(DIR).writes, stats.writes, "open {n} wrote");
        assert!(snapshot(&disk) == made, "open {n} changed the files");
        drop(sb);
        if n % 2 == 1 {
            disk.crash();
        }
    }
}

#[test]
fn a_copy_of_format_4_is_laid_out_as_documented() {
    let disk = sim(15);
    let mut sb = open(&disk).unwrap();
    for recovering in [true, false] {
        let s = SuperblockState {
            recovering,
            ..state(8)
        };
        let g = sb.write(&s).unwrap();
        let b = bytes(&disk, (g % 2) as usize);
        assert_eq!(b.len(), 12_288);
        assert_eq!(&b[0..8], b"ZRSUP\0\0\x04");
        assert_eq!(u64_at(&b, 8), g);
        assert_eq!(u64_at(&b, 16), s.cluster_id);
        assert_eq!(u32_at(&b, 24), s.partition);
        assert_eq!(b[28], 0, "the store: batch files");
        assert_eq!(b[29], u8::from(recovering), "the state");
        assert_eq!(&b[30..32], &[0, 0]);
        assert_eq!(u64_at(&b, 32), s.view);
        assert_eq!(u64_at(&b, 40), s.voted_view);
        assert_eq!(u64_at(&b, 48), s.commit_lsn.0);
        assert_eq!(u64_at(&b, 56), s.commit_chain_hash);
        assert_eq!(u64_at(&b, 64), s.base.0);
        assert_eq!(u64_at(&b, 72), s.base_chain_hash);
        assert_eq!(u32_at(&b, 80), 0, "no group area");
        assert_eq!(u32_at(&b, 84), 0, "the incarnation");
        assert!(
            b[88..4092].iter().all(|x| *x == 0),
            "the areas for later fields"
        );
        assert_eq!(
            u32_at(&b, 4092),
            crc32c_append(crc32c(&b[..4092]), &b[4096..])
        );
        assert!(b[4096..].iter().all(|x| *x == 0), "blocks 1 and 2");
        // Both copies hold the state.
        assert_eq!(bytes(&disk, 1 - (g % 2) as usize), v4(g - 1, &s));
    }
}

#[test]
fn each_copy_is_its_own_file_of_one_unit_and_a_write_touches_one_of_them() {
    let disk = written(16, &state(5));
    assert_eq!(names(&disk), [SUPERBLOCK_NAME, TWIN]);
    let mut sb = open(&disk).unwrap();
    for copy in 0..2 {
        assert_eq!(bytes(&disk, copy).len(), COPY, "{}", name(copy));
    }
    // A commit point alone goes to the older copy, whole, and to no other
    // place.
    let before = [bytes(&disk, 0), bytes(&disk, 1)];
    let g = sb.generation();
    let s = committed(state(5), 777);
    assert_eq!(sb.write(&s).unwrap(), g + 1);
    let w = ((g + 1) % 2) as usize;
    assert_eq!(bytes(&disk, w), v4(g + 1, &s));
    assert_eq!(bytes(&disk, 1 - w), before[1 - w]);
    assert_eq!(names(&disk), [SUPERBLOCK_NAME, TWIN]);
}

#[test]
fn a_file_is_a_copy_rounded_up_to_the_write_unit_and_one_of_another_length_is_made_anew_by_the_next_write_to_it()
 {
    // The unit of a directory, and the length of each file in it.
    let lengths = [
        (512, COPY),
        (UNIT, COPY),
        (16_384, 16_384),
        (32_768, 32_768),
        (65_536, 65_536),
    ];
    for (unit, len) in lengths {
        for (other_unit, other_len) in lengths {
            let what = format!("written on a unit of {unit}, opened on one of {other_unit}");
            let disk = sim(17);
            disk.set_write_unit(unit);
            let mut sb = open(&disk).unwrap();
            assert_eq!(sb.write(&state(2)).unwrap(), 2, "{what}");
            drop(sb);
            // Generation 2 in the first file, 1 in the twin, each followed by
            // zeros to the end of its file, which the checksum covers.
            for copy in 0..2 {
                let b = bytes(&disk, copy);
                assert_eq!(b.len(), len, "{what}");
                let copy = &v4(2 - copy as u64, &state(2));
                assert_eq!(&b[..CRC_AT], &copy[..CRC_AT], "{what}");
                assert_eq!(u32_at(&b, CRC_AT), crc(&b), "{what}");
                assert!(b[AREA_AT..].iter().all(|x| *x == 0), "{what}");
            }
            // No open writes a file for its length alone.
            disk.set_write_unit(other_unit);
            let before = snapshot(&disk);
            let mut sb = open(&disk).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(held(&sb), (2, state(2)), "{what}");
            assert!(snapshot(&disk) == before, "{what}: the open wrote");
            // Each file is made anew at the directory's length when a write
            // comes to it.
            assert_eq!(sb.write(&committed(state(2), 5)).unwrap(), 3, "{what}");
            assert_eq!(bytes(&disk, 1).len(), other_len, "{what}");
            assert_eq!(bytes(&disk, 0).len(), len, "{what}");
            assert_eq!(sb.write(&state(3)).unwrap(), 5, "{what}");
            for copy in 0..2 {
                assert_eq!(bytes(&disk, copy).len(), other_len, "{what}");
            }
            drop(sb);
            disk.crash();
            drop(reopened(&disk, 5, &state(3), &what));
        }
    }
}

#[test]
fn an_open_or_a_write_that_would_pass_the_last_generation_writes_nothing() {
    let last = u64::MAX;
    // The copy taken at the last generation, beside no other: the open would
    // write at last + 1, and writes nothing.
    let disk = sim(18);
    put(&disk, TWIN, &v4(last, &state(2)));
    let before = snapshot(&disk);
    let mut sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (last, state(2)));
    assert!(
        snapshot(&disk) == before,
        "an open past the last generation wrote"
    );
    // Even a commit point alone would pass it.
    assert!(matches!(
        sb.write(&committed(state(2), 1)),
        Err(LogError::Corrupt { .. })
    ));
    assert!(
        snapshot(&disk) == before,
        "a write past the last generation wrote"
    );
    drop(sb);
    // The copy taken one below it: the open writes the other at the last
    // generation, and then nothing more is taken.
    let disk = sim(18);
    put(&disk, SUPERBLOCK_NAME, &v4(last - 1, &state(2)));
    let mut sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (last, state(2)));
    assert_eq!(bytes(&disk, 1), v4(last, &state(2)));
    let before = snapshot(&disk);
    assert!(matches!(
        sb.write(&committed(state(2), 1)),
        Err(LogError::Corrupt { .. })
    ));
    assert!(
        snapshot(&disk) == before,
        "a write past the last generation wrote"
    );
}

#[test]
fn damage_at_rest_to_either_copy_after_any_write_leaves_every_field_relied_on() {
    for single in [false, true] {
        for copy in 0..2 {
            for at in [
                0u64, 20, 33, 47, 70, 85, 100, 2100, 4093, 4096, 8000, 12_287,
            ] {
                let what = format!("single {single}, {}, byte {at}", name(copy));
                let disk = written(19, &state(2));
                let mut sb = open(&disk).unwrap();
                let last = if single {
                    committed(state(2), 900)
                } else {
                    state(3)
                };
                sb.write(&last).unwrap();
                drop(sb);
                assert!(disk.corrupt(DIR, name(copy), at, 0x10), "{what}");
                let got = *open(&disk).unwrap().state();
                assert_eq!(relied(&got), relied(&last), "{what}");
                // Nothing relies on the commit point that is durable: it is
                // the last one written or the one before it.
                assert!(
                    got == last || (single && got == state(2)),
                    "{what}: {got:?}"
                );
            }
        }
    }
}

#[test]
fn a_flip_of_any_bit_of_the_newest_copy_never_yields_a_lower_voted_view() {
    for single in [false, true] {
        let disk = written(20, &state(2));
        let mut sb = open(&disk).unwrap();
        let last = if single {
            committed(state(2), 900)
        } else {
            state(3)
        };
        let g = sb.write(&last).unwrap();
        drop(sb);
        let newest = (g % 2) as usize;
        let files = [bytes(&disk, 0), bytes(&disk, 1)];
        // Every bit of the fields and of the checksum, and one bit of every
        // other byte: a checksum of 32 bits finds every flip of one.
        let bits = (0..COPY).flat_map(|at| {
            let every = at < 128 || (4088..4100).contains(&at);
            let one = at * 8 + at % 8;
            (at * 8..at * 8 + 8).filter(move |bit| every || *bit == one)
        });
        for bit in bits {
            let disk = sim(21);
            let mut flipped = files[newest].clone();
            flipped[bit / 8] ^= 1 << (bit % 8);
            put(&disk, name(newest), &flipped);
            put(&disk, name(1 - newest), &files[1 - newest]);
            let got = *open(&disk).unwrap().state();
            assert_eq!(
                got.voted_view,
                last.voted_view,
                "single {single}, bit {bit} of {}",
                name(newest)
            );
        }
    }
}

#[test]
fn a_read_that_fails_at_open_fails_it_and_nothing_is_made_or_written() {
    // Both files whole, and the twin alone.
    for lost_first in [false, true] {
        let disk = written(22, &state(2));
        if lost_first {
            lose(&disk, SUPERBLOCK_NAME);
        }
        let before = snapshot(&disk);
        disk.fail_next_reads_in(DIR, 1);
        assert!(
            matches!(open(&disk), Err(LogError::Io(_))),
            "the first name lost: {lost_first}"
        );
        assert!(
            snapshot(&disk) == before,
            "a failed read was taken for no copy"
        );
        // The next open reads.
        assert_eq!(open(&disk).unwrap().state(), &state(2));
    }
}

#[test]
fn a_whole_copy_in_the_file_of_the_other_parity_is_no_copy_and_the_open_takes_the_older_one() {
    // A newer copy of odd generation in `superblock`, and one of even
    // generation in the twin, each beside a whole older copy in its place.
    // The open writes the older copy's state over it at the next
    // generation.
    for (misplaced, newer, older) in [(0, 7, 5), (1, 8, 6)] {
        let what = format!("generation {newer} in {}", name(misplaced));
        let disk = sim(23);
        put(&disk, name(misplaced), &v4(newer, &state(9)));
        put(&disk, name(1 - misplaced), &v4(older, &state(5)));
        let sb = open(&disk).unwrap();
        assert_eq!(held(&sb), (older + 1, state(5)), "{what}");
        assert!(sb.damaged_copy(), "{what}");
        assert_eq!(bytes(&disk, misplaced), v4(older + 1, &state(5)), "{what}");
    }
}

/// A file of formats 1 to 3 stops the open as unsupported, naming its
/// format, whatever its layout: a copy of 512 bytes at the start and one at
/// half its length, of two units of 512 bytes to 64 KiB, with either copy
/// there or both. Three of those lengths are lengths of a file of format 4
/// too. The file is left byte for byte, and no twin is made.
#[test]
fn a_superblock_of_formats_1_to_3_in_any_layout_stops_the_open_as_unsupported_and_is_left_byte_for_byte()
 {
    for format in 1..=3u8 {
        for half in [512usize, UNIT, 8192, 16_384, 32_768, 65_536] {
            for there in [[true, false], [false, true], [true, true]] {
                let what = format!("format {format}, copies {there:?}, {half} bytes apart");
                let disk = sim(24);
                let mut old = vec![0u8; 2 * half];
                for (slot, there) in there.into_iter().enumerate() {
                    if there {
                        let copy = old_copy(format, 2 + slot as u64, &state(2));
                        old[slot * half..slot * half + 512].copy_from_slice(&copy);
                    }
                }
                put(&disk, SUPERBLOCK_NAME, &old);
                let said = refused(&disk, &what);
                assert!(said.contains(&format!("format {format}")), "{what}: {said}");
                assert_eq!(bytes(&disk, 0), old, "{what}");
                assert_eq!(file(&disk, 1), None, "{what}: a twin was made");
            }
        }
    }
}

/// A copy of a later version, `len` bytes long, whole by the rule that
/// every version keeps: its checksum at 4092 matches every other byte.
fn later(version: u8, generation: u64, len: usize) -> Vec<u8> {
    let mut b = v4(generation, &state(2));
    b.resize(len, 0);
    b[7] = version;
    b[len - 1] = 0x5a;
    reseal(&mut b);
    b
}

#[test]
fn a_copy_of_a_later_version_in_either_file_stops_the_open_and_nothing_is_made_or_written() {
    for (version, len) in [(5u8, COPY), (5, 16_384), (200, UNIT), (9, 24_576)] {
        let what = format!("version {version}, {len} bytes");
        // In the first file, beside a whole copy of version 4 that is newer.
        let disk = written(25, &state(2));
        put(&disk, SUPERBLOCK_NAME, &later(version, 4, len));
        put(&disk, TWIN, &v4(7, &state(3)));
        let said = refused(&disk, &what);
        assert!(
            said.contains(&format!("version {version}")),
            "{what}: {said}"
        );
        // In the twin.
        let disk = written(26, &state(2));
        put(&disk, TWIN, &later(version, 3, len));
        refused(&disk, &what);
        // In the twin, with the first name lost: nothing is made.
        lose(&disk, SUPERBLOCK_NAME);
        refused(&disk, &what);
        assert_eq!(file(&disk, 0), None, "{what}: a superblock was made");
    }
}

#[test]
fn a_copy_whose_version_byte_flipped_is_damage_and_not_a_later_version() {
    for bit in 0..8 {
        let disk = written(27, &state(2));
        assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 7, 1 << bit));
        let sb = open(&disk).unwrap();
        // Generation 1 is taken, and its state written over the damaged
        // copy at 2.
        assert_eq!(held(&sb), (2, state(2)), "bit {bit}");
        assert!(sb.damaged_copy());
        assert_eq!(bytes(&disk, 0), v4(2, &state(2)), "bit {bit}");
    }
}

/// Sets byte `at` of the copy in `copy`'s file to `value`, and seals it
/// again, so that the copy is whole.
fn set_whole(disk: &SimDisk, copy: usize, at: usize, value: u8) {
    let mut b = bytes(disk, copy);
    b[at] = value;
    reseal(&mut b);
    put(disk, name(copy), &b);
}

#[test]
fn a_byte_set_in_the_area_that_must_be_understood_stops_the_open_and_nothing_is_written() {
    for copy in 0..2 {
        for at in (96..2048).step_by(97).chain([2047]) {
            let disk = written(28, &state(2));
            set_whole(&disk, copy, at, 0x01);
            refused(&disk, &format!("byte {at} of {}", name(copy)));
        }
    }
}

#[test]
fn the_time_of_the_incarnation_lies_at_88_to_96_and_set_stops_the_open_naming_it() {
    // A copy written holds it at zero.
    let disk = written(29, &state(2));
    for copy in 0..2 {
        assert_eq!(u64_at(&bytes(&disk, copy), 88), 0, "{}", name(copy));
    }
    for copy in 0..2 {
        for at in [88, 91, 95] {
            let disk = written(29, &state(2));
            set_whole(&disk, copy, at, 0x01);
            let said = refused(&disk, &format!("byte {at} of {}", name(copy)));
            assert!(
                said.contains("incarnation_at"),
                "byte {at} of {}: {said}",
                name(copy)
            );
        }
        // The area that must be understood starts after it.
        let disk = written(29, &state(2));
        set_whole(&disk, copy, 96, 0x01);
        let said = refused(&disk, &format!("byte 96 of {}", name(copy)));
        assert!(
            said.contains("byte 96") && !said.contains("incarnation_at"),
            "byte 96 of {}: {said}",
            name(copy)
        );
    }
}

#[test]
fn the_area_carried_for_later_fields_is_kept_through_opens_and_writes_of_every_kind() {
    let carried: Vec<u8> = (0..2044u32).map(|i| (i % 251) as u8 + 1).collect();
    // In both copies, and in the newer one alone.
    for both in [true, false] {
        let disk = written(30, &state(2));
        for copy in 0..2 {
            if both || copy == 0 {
                let mut b = bytes(&disk, copy);
                b[2048..4092].copy_from_slice(&carried);
                reseal(&mut b);
                put(&disk, name(copy), &b);
            }
        }
        let mut sb = open(&disk).unwrap();
        assert_eq!(sb.state(), &state(2));
        sb.write(&state(3)).unwrap();
        sb.write(&committed(state(3), 999)).unwrap();
        drop(sb);
        disk.crash();
        drop(open(&disk).unwrap());
        for copy in 0..2 {
            assert_eq!(
                &bytes(&disk, copy)[2048..4092],
                &carried[..],
                "both {both}, {}",
                name(copy)
            );
        }
    }
}

#[test]
fn a_superblock_that_lost_its_first_name_is_trusted_on_its_twin_and_keeps_the_vote() {
    let disk = written(31, &state(2));
    lose(&disk, SUPERBLOCK_NAME);
    let sb = open(&disk).unwrap();
    // Generation 1 is taken, and its state written at 2 in a file made anew.
    assert_eq!(held(&sb), (2, state(2)));
    drop(sb);
    assert_eq!(names(&disk), [SUPERBLOCK_NAME, TWIN]);
    assert_eq!(bytes(&disk, 0), v4(2, &state(2)));
    lose(&disk, TWIN);
    assert_eq!(open(&disk).unwrap().state(), &state(2));
}

#[test]
fn only_a_write_of_the_commit_point_alone_not_recovering_and_beside_a_whole_copy_goes_to_one_copy()
{
    let disk = sim(32);
    let calls = |disk: &SimDisk, before: zr_io::SimStats| {
        let now = disk.stats_in(DIR);
        (now.writes - before.writes, now.syncs - before.syncs)
    };
    let mut sb = open(&disk).unwrap();
    // From generation 0 the twin is not whole: two copies.
    let before = disk.stats_in(DIR);
    sb.write(&committed(SuperblockState::default(), 5)).unwrap();
    assert_eq!(calls(&disk, before), (2, 2), "from generation 0");
    let mut s = state(2);
    sb.write(&s).unwrap();
    type Change = fn(SuperblockState) -> SuperblockState;
    let changes: [(&str, Change, u64); 22] = [
        ("a commit point", |s| committed(s, 70), 1),
        ("the same state", |s| s, 1),
        (
            "the view",
            |s| SuperblockState {
                view: s.view + 1,
                ..s
            },
            2,
        ),
        (
            "a vote",
            |s| SuperblockState {
                voted_view: s.voted_view + 1,
                ..s
            },
            2,
        ),
        (
            "the base",
            |s| SuperblockState {
                base: Lsn(s.base.0 + 1),
                ..s
            },
            2,
        ),
        (
            "the base's hash",
            |s| SuperblockState {
                base_chain_hash: s.base_chain_hash + 1,
                ..s
            },
            2,
        ),
        (
            "the cluster",
            |s| SuperblockState {
                cluster_id: s.cluster_id + 1,
                ..s
            },
            2,
        ),
        (
            "the partition",
            |s| SuperblockState {
                partition: s.partition + 1,
                ..s
            },
            2,
        ),
        (
            "recovering",
            |s| SuperblockState {
                recovering: true,
                ..s
            },
            2,
        ),
        // Recovering is relied on, so every write of a recovering state goes
        // to both.
        ("a commit point while recovering", |s| committed(s, 71), 2),
        ("the same state while recovering", |s| s, 2),
        (
            "recovering no more",
            |s| SuperblockState {
                recovering: false,
                ..s
            },
            2,
        ),
        ("a commit point again", |s| committed(s, 72), 1),
        (
            "setting exposed and q_rec",
            |s| SuperblockState {
                exposed: true,
                q_rec: 3,
                ..s
            },
            2,
        ),
        ("a commit point while exposed", |s| committed(s, 73), 1),
        ("lowering q_rec", |s| SuperblockState { q_rec: 2, ..s }, 2),
        (
            "clearing exposed and q_rec",
            |s| SuperblockState {
                exposed: false,
                q_rec: 0,
                ..s
            },
            2,
        ),
        ("a commit point after clearing", |s| committed(s, 74), 1),
        (
            "setting incarnation and incarnation_at",
            |s| SuperblockState {
                incarnation: 1,
                incarnation_at: 1_700_000_000_000,
                ..s
            },
            2,
        ),
        (
            "a commit point while incarnation is set",
            |s| committed(s, 75),
            1,
        ),
        (
            "advancing incarnation_at",
            |s| SuperblockState {
                incarnation: 2,
                incarnation_at: 1_700_003_600_000,
                ..s
            },
            2,
        ),
        (
            "lowering incarnation after truncating an abandoned entry",
            |s| SuperblockState {
                incarnation: 1,
                incarnation_at: 1_700_000_000_000,
                ..s
            },
            2,
        ),
    ];
    for (what, change, copies) in changes {
        let next = change(s);
        let before = disk.stats_in(DIR);
        sb.write(&next).unwrap();
        assert_eq!(calls(&disk, before), (copies, copies), "{what}");
        s = next;
    }
    // After an open beside a whole copy that holds the same, a commit point
    // alone goes to one.
    drop(sb);
    let mut sb = open(&disk).unwrap();
    let before = disk.stats_in(DIR);
    sb.write(&committed(s, 90)).unwrap();
    assert_eq!(calls(&disk, before), (1, 1), "after an open");
}

#[test]
fn a_field_this_build_has_no_code_for_or_a_byte_zero_by_rule_set_stops_the_open_and_nothing_is_written()
 {
    let cases: Vec<(&str, usize, u8)> = vec![
        ("the store's byte at 2", 28, 2),
        ("the store's byte at 255", 28, 255),
        ("exposed without q_rec", 29, 0x02),
        ("a state bit with no meaning", 29, 0x04),
        ("the last state bit", 29, 0x80),
        ("q_rec without exposed", 30, 1),
        ("byte 31", 31, 1),
        ("incarnation_at with incarnation 0", 88, 1),
        ("incarnation_at last byte with incarnation 0", 95, 1),
        ("a group area of 1 byte", 80, 1),
        ("a group area of 8,193 bytes", 81, 0x20),
        ("a byte past the group area", 12_287, 1),
        ("a byte at the start of the group area's blocks", 4096, 1),
    ];
    for copy in 0..2 {
        for (what, at, value) in &cases {
            let disk = written(33, &state(2));
            let mut b = bytes(&disk, copy);
            // At 81, L = 0x2000 + 1 = 8,193: one more than blocks 1 and 2
            // hold.
            b[*at] = *value;
            if *at == 81 {
                b[80] = 1;
            }
            reseal(&mut b);
            put(&disk, name(copy), &b);
            refused(&disk, &format!("{what} in {}", name(copy)));
        }
    }
    // A group area that is in bounds stops `open` too: it reads none.
    let disk = written(34, &state(2));
    let mut b = bytes(&disk, 0);
    b[80..84].copy_from_slice(&3u32.to_le_bytes());
    b[4096..4099].copy_from_slice(&[1, 2, 3]);
    reseal(&mut b);
    put(&disk, SUPERBLOCK_NAME, &b);
    refused(&disk, "a group area of 3 bytes");
}

/// A twin left damaged at generation 0 after its directory sync failed may
/// have a name only in the cache, which an open or remake at generation 0
/// leaves alone. Right after a marked open, after a later unmarked open, and
/// after a remake, the first write must make the twin anew and sync the
/// directory before writing over `superblock`, so a failed write to
/// `superblock` followed by a crash still leaves the twin whole.
#[test]
fn a_write_from_generation_0_makes_a_damaged_twin_anew_before_writing_over_superblock() {
    let mut in_doubt = 0;
    for how in ["marked", "unmarked", "remake"] {
        for seed in 0..16 {
            let what = format!("{how}, seed {seed}");
            let disk = sim(seed);
            let mut sb = open(&disk).unwrap();
            disk.fail_next_dir_syncs_in(DIR, 1);
            assert!(sb.write(&state(1)).is_err(), "{what}");
            drop(sb);
            let forgotten = !disk.durable_names(DIR).iter().any(|n| n == TWIN);
            in_doubt += u32::from(forgotten);
            assert!(disk.corrupt(DIR, TWIN, 100, 0x01), "{what}");
            let mut sb = if how == "remake" {
                assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 100, 0x01), "{what}");
                Superblock::remake(disk.dir(DIR)).unwrap_or_else(|e| panic!("{what}: {e}"))
            } else {
                let first = open(&disk).unwrap_or_else(|e| panic!("{what}: {e}"));
                if how == "unmarked" {
                    drop(first);
                    open(&disk).unwrap_or_else(|e| panic!("{what}: {e}"))
                } else {
                    first
                }
            };
            assert_eq!(held(&sb), (0, SuperblockState::default()), "{what}");
            let next = state(2);
            sb.begin_write(&next, None).unwrap();
            let mut writes = 0;
            let err = loop {
                let before = disk.stats_in(DIR).writes;
                match sb.write_step() {
                    Ok(None) => {
                        if disk.stats_in(DIR).writes > before {
                            writes += 1;
                            if writes == 1 {
                                disk.fail_next_writes(1);
                            }
                        }
                    }
                    Ok(Some(g)) => panic!("{what}: write succeeded at {g}"),
                    Err(e) => break e,
                }
            };
            assert!(matches!(err, LogError::Io(_)), "{what}: {err}");
            assert!(
                disk.durable_names(DIR).iter().any(|n| n == TWIN),
                "{what}: the twin's name was not durable before writing over superblock"
            );
            drop(sb);
            disk.crash();
            let after = open(&disk).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(after.state(), &next, "{what}");
        }
    }
    assert!(
        in_doubt > 0,
        "on no disk was the twin's name forgotten when its directory sync failed"
    );
}

#[test]
fn incarnation_and_incarnation_at_persist_as_pairs_and_reject_zero_with_time() {
    let disk = sim(410);
    let base = state(2);
    let mut sb = Superblock::format(disk.dir(DIR), &base, StoreKind::BatchFiles).unwrap();

    // Zero incarnation with non-zero incarnation_at is refused without stopping the superblock.
    let bad = SuperblockState {
        incarnation: 0,
        incarnation_at: 123,
        ..base
    };
    let err = sb.begin_write(&bad, None).unwrap_err();
    assert!(matches!(err, LogError::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput));
    let fmt_err = Superblock::format(disk.dir("bad"), &bad, StoreKind::BatchFiles)
        .err()
        .expect("format rejects zero incarnation with non-zero incarnation_at");
    assert!(matches!(fmt_err, LogError::Io(ref e) if e.kind() == io::ErrorKind::InvalidInput));

    // Setting incarnation (including decided_at == 0) writes both copies and reloads identically.
    let inc1_zero = SuperblockState {
        incarnation: 1,
        incarnation_at: 0,
        ..base
    };
    sb.write(&inc1_zero).unwrap();
    drop(sb);
    let mut sb = open(&disk).unwrap();
    assert_eq!(sb.state(), &inc1_zero);
    for copy in 0..2 {
        assert_eq!(u32_at(&bytes(&disk, copy), 84), 1);
        assert_eq!(u64_at(&bytes(&disk, copy), 88), 0);
    }

    // Advancing incarnation and lowering back down after cutting an abandoned entry both persist.
    let inc2 = SuperblockState {
        view: 9,
        voted_view: 9,
        incarnation: 2,
        incarnation_at: 1_700_003_600_789,
        ..inc1_zero
    };
    sb.write(&inc2).unwrap();
    let lowered = SuperblockState {
        view: 10,
        voted_view: 10,
        incarnation: 1,
        incarnation_at: 1_700_000_000_111,
        ..inc2
    };
    sb.write(&lowered).unwrap();
    drop(sb);
    let reopened = open(&disk).unwrap();
    assert_eq!(reopened.state(), &lowered);
    for copy in 0..2 {
        assert_eq!(u32_at(&bytes(&disk, copy), 84), 1);
        assert_eq!(u64_at(&bytes(&disk, copy), 88), 1_700_000_000_111);
    }
}
