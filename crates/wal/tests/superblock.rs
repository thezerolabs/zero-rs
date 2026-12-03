//! The superblock on a simulated disk: two files of one copy each, written
//! in turn, crashes and failed writes and syncs at every step, damage, and
//! the files it refuses.

use std::io;

use zr_base::Rng;
use zr_base::crc::{crc32c, crc32c_append};
use zr_core::{LogError, Lsn};
use zr_io::{Faults, SimClock, SimDisk};

use zero_rs_wal::{SUPERBLOCK_NAME, Superblock, SuperblockState};

const DIR: &str = "replica";
/// The file of the odd generations.
const TWIN: &str = "superblock.1";
/// The length of a copy, and of each of the two files.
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
/// whether the replica is recovering, which one state in three says (`n` of
/// 1, 4, 7 and so on).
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

fn name(copy: usize) -> &'static str {
    [SUPERBLOCK_NAME, TWIN][copy]
}

fn file(disk: &SimDisk, copy: usize) -> Option<Vec<u8>> {
    disk.read_file(DIR, name(copy))
}

fn bytes(disk: &SimDisk, copy: usize) -> Vec<u8> {
    file(disk, copy).expect("the file exists")
}

/// The generation the copy in a file holds.
fn generation_in(disk: &SimDisk, copy: usize) -> u64 {
    u64_at(&bytes(disk, copy), 8)
}

fn listed(disk: &SimDisk) -> Vec<String> {
    let mut names = disk.dir(DIR).list().unwrap();
    names.sort();
    names
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("four bytes"))
}

/// The checksum of a copy: every byte of it but the checksum's own.
fn crc(b: &[u8]) -> u32 {
    crc32c_append(crc32c(&b[..CRC_AT]), &b[AREA_AT..])
}

fn reseal(b: &mut [u8]) {
    let c = crc(b);
    b[CRC_AT..AREA_AT].copy_from_slice(&c.to_le_bytes());
}

/// A copy of version 4 at `generation` holding `s`, made by hand from the
/// layout: the store's byte 0, no group area, and nothing in the areas for
/// later fields.
fn v4(generation: u64, s: &SuperblockState) -> Vec<u8> {
    let mut b = vec![0u8; COPY];
    b[0..8].copy_from_slice(b"ZRSUP\0\0\x04");
    b[8..16].copy_from_slice(&generation.to_le_bytes());
    b[16..24].copy_from_slice(&s.cluster_id.to_le_bytes());
    b[24..28].copy_from_slice(&s.partition.to_le_bytes());
    b[29] = u8::from(s.recovering);
    b[32..40].copy_from_slice(&s.view.to_le_bytes());
    b[40..48].copy_from_slice(&s.voted_view.to_le_bytes());
    b[48..56].copy_from_slice(&s.commit_lsn.0.to_le_bytes());
    b[56..64].copy_from_slice(&s.commit_chain_hash.to_le_bytes());
    b[64..72].copy_from_slice(&s.base.0.to_le_bytes());
    b[72..80].copy_from_slice(&s.base_chain_hash.to_le_bytes());
    reseal(&mut b);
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
type Seen = (Option<Vec<u8>>, Option<Vec<u8>>, Vec<String>);

fn seen(disk: &SimDisk) -> Seen {
    (file(disk, 0), file(disk, 1), listed(disk))
}

/// Opens the superblock twice, and checks that each open is refused as a
/// format this build does not read and leaves the directory as it was.
/// Returns what the refusal said.
fn refused(disk: &SimDisk, what: &str) -> String {
    let before = seen(disk);
    let mut said = String::new();
    for _ in 0..2 {
        match open(disk) {
            Err(LogError::Io(e)) if e.kind() == io::ErrorKind::Unsupported => said = e.to_string(),
            Err(e) => panic!("{what}: {e}"),
            Ok(sb) => panic!("{what}: taken at generation {}", sb.generation()),
        }
        assert!(
            seen(disk) == before,
            "{what}: an open that was refused wrote"
        );
    }
    said
}

fn number(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|text| text.parse().ok())
}

/// A disk whose superblock holds `relied` at generation 2 in both files
/// after a write of two copies: generation 1 in the twin and 2 in the first.
fn written(seed: u64, relied: &SuperblockState) -> SimDisk {
    let disk = sim(seed);
    let mut sb = open(&disk).unwrap();
    assert_eq!(sb.write(relied).unwrap(), 2);
    disk
}

#[test]
fn a_new_superblock_is_at_generation_0_and_holds_zeros() {
    let disk = sim(1);
    let sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (0, SuperblockState::default()));
    assert_eq!(bytes(&disk, 0), v4(0, &SuperblockState::default()));
    // The file of the odd generations is made by the first write.
    assert_eq!(listed(&disk), vec![SUPERBLOCK_NAME.to_string()]);
    drop(sb);
    disk.crash();
    let sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (0, SuperblockState::default()));
}

#[test]
fn a_superblock_made_again_stays_untrusted_at_generation_0_after_any_number_of_opens() {
    let disk = sim(11);
    drop(open(&disk).unwrap());
    let made = seen(&disk);
    for n in 0..6 {
        let stats = disk.stats_in(DIR);
        let sb = open(&disk).unwrap();
        assert_eq!(held(&sb), (0, SuperblockState::default()), "open {n}");
        assert!(sb.damaged_copy(), "open {n}");
        assert_eq!(disk.stats_in(DIR).writes, stats.writes, "open {n} wrote");
        assert!(seen(&disk) == made, "open {n} changed the files");
        drop(sb);
        if n % 2 == 1 {
            disk.crash();
        }
    }
}

#[test]
fn a_copy_of_format_4_is_laid_out_as_documented() {
    let disk = sim(13);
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
    let disk = written(12, &state(5));
    assert_eq!(listed(&disk), vec![SUPERBLOCK_NAME, TWIN]);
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
    assert_eq!(listed(&disk), vec![SUPERBLOCK_NAME, TWIN]);
}

#[test]
fn each_write_goes_over_the_older_copy_and_outlasts_a_crash() {
    let disk = sim(2);
    let mut sb = open(&disk).unwrap();
    for n in 1..=6 {
        let g = sb.generation();
        // The views change at each write: it goes to both copies in turn,
        // the older first.
        assert_eq!(sb.write(&state(n)).unwrap(), g + 2, "write {n}");
        assert_eq!(held(&sb), (g + 2, state(n)));
        for generation in [g + 1, g + 2] {
            let copy = (generation % 2) as usize;
            assert_eq!(bytes(&disk, copy), v4(generation, &state(n)), "write {n}");
        }
        drop(sb);
        disk.crash();
        // The open writes the copy taken to both again.
        sb = open(&disk).unwrap();
        assert_eq!(held(&sb), (g + 3, state(n)), "write {n}");
    }
}

#[test]
fn a_newer_copy_with_any_bit_flipped_gives_way_to_the_older_one() {
    for at in 0..COPY {
        let disk = written(3, &state(2));
        // Generation 2 is in the first file.
        assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, at as u64, 1 << (at % 8)));
        let mut sb = open(&disk).unwrap();
        // The twin holds the same state, at generation 1. The open writes it
        // over the damaged copy at 2, and again in its own place at 3.
        assert_eq!(held(&sb), (3, state(2)), "byte {at}");
        assert!(sb.damaged_copy(), "byte {at}");
        assert_eq!(bytes(&disk, 0), v4(2, &state(2)), "byte {at}");
        assert_eq!(sb.write(&state(6)).unwrap(), 5);
        drop(sb);
        disk.crash();
        assert_eq!(held(&open(&disk).unwrap()), (6, state(6)), "byte {at}");
    }
}

#[test]
fn a_newer_copy_torn_at_any_byte_gives_way_to_the_older_one() {
    // A write that failed part of the way left the first `n` bytes of the
    // new copy over the old one: within a sector, which a crash alone does
    // not do.
    let disk = sim(4);
    let mut sb = open(&disk).unwrap();
    sb.write(&state(2)).unwrap();
    let old = bytes(&disk, 0);
    sb.write(&state(3)).unwrap();
    let twin = bytes(&disk, 1);
    let new = bytes(&disk, 0);
    drop(sb);
    assert_eq!(
        (u64_at(&old, 8), u64_at(&twin, 8), u64_at(&new, 8)),
        (2, 3, 4)
    );
    for n in 0..=COPY {
        let mut torn = new[..n].to_vec();
        torn.extend_from_slice(&old[n..]);
        put(&disk, SUPERBLOCK_NAME, &torn);
        put(&disk, TWIN, &twin);
        let sb = open(&disk).unwrap();
        // Generation 4's state is in the twin at 3 as well. Whole, the
        // first file gives generation 4, and the open writes 5 into the
        // twin; torn, the open writes 4 over it and then 5 into the twin.
        // Torn only where the two copies agree, it is generation 2, whole.
        let expect = if torn == old {
            (4, false)
        } else {
            (5, torn != new)
        };
        assert_eq!(
            (held(&sb), sb.damaged_copy()),
            ((expect.0, state(3)), expect.1),
            "the first {n} bytes written"
        );
    }
}

#[test]
fn two_damaged_copies_are_reported_and_not_guessed_at() {
    let disk = written(5, &state(2));
    assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 20, 4));
    assert!(disk.corrupt(DIR, TWIN, 5000, 1));
    let before = seen(&disk);
    for _ in 0..2 {
        match open(&disk) {
            Err(LogError::Corrupt { detail, .. }) => {
                assert!(detail.contains("both copies"), "{detail}")
            }
            Err(e) => panic!("{e}"),
            Ok(sb) => panic!("generation {} taken from damaged copies", sb.generation()),
        }
        assert!(seen(&disk) == before, "an open that failed wrote");
    }
}

#[test]
fn a_superblock_at_the_last_generation_takes_no_write_and_keeps_its_state() {
    // Found by fuzzing: a sound copy at generation u64::MAX, which no number
    // of writes reaches. The next write was numbered by adding one, which
    // overflowed; without overflow checks it went to the first copy as
    // generation 0 and was reported done, and the next open passed over it.
    let disk = written(9, &state(2));
    put(&disk, TWIN, &v4(u64::MAX, &state(2)));
    let mut sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (u64::MAX, state(2)));
    let before = seen(&disk);
    for _ in 0..2 {
        match sb.write(&state(3)) {
            Err(LogError::Corrupt { detail, .. }) => {
                assert!(detail.contains("last generation"), "{detail}")
            }
            Err(e) => panic!("{e}"),
            Ok(g) => panic!("a write after the last generation took generation {g}"),
        }
        assert_eq!(held(&sb), (u64::MAX, state(2)));
        assert!(seen(&disk) == before, "a write that was refused wrote");
    }
    drop(sb);
    disk.crash();
    assert_eq!(held(&open(&disk).unwrap()), (u64::MAX, state(2)));
}

#[test]
fn an_open_or_a_write_that_would_pass_the_last_generation_writes_nothing() {
    let last = u64::MAX;
    // The twin not whole: the open would write at last + 1.
    let disk = sim(14);
    put(&disk, SUPERBLOCK_NAME, &v4(last - 1, &state(2)));
    let before = seen(&disk);
    let mut sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (last - 1, state(2)));
    assert!(
        seen(&disk) == before,
        "an open past the last generation wrote"
    );
    // Nothing is known of the twin, so even a commit point alone goes to
    // both copies, and the second would be past the last generation.
    assert!(matches!(
        sb.write(&committed(state(2), 1)),
        Err(LogError::Corrupt { .. })
    ));
    assert!(
        seen(&disk) == before,
        "a write past the last generation wrote"
    );
    drop(sb);
    // The twin whole: the open writes up to the last generation, and then
    // nothing more is taken.
    put(&disk, TWIN, &v4(last - 2, &state(2)));
    let mut sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (last, state(2)));
    let before = seen(&disk);
    assert!(matches!(
        sb.write(&committed(state(2), 1)),
        Err(LogError::Corrupt { .. })
    ));
    assert!(
        seen(&disk) == before,
        "a write past the last generation wrote"
    );
}

#[test]
fn a_superblock_file_that_is_not_two_copies_long_or_holds_only_zeros_is_reported() {
    for len in [
        0usize, 1, 511, 512, 1023, 1024, 1025, 2048, 4096, 8192, 12_287, 12_288, 12_289, 16_384,
        24_576,
    ] {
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
    sb.write(&state(2)).unwrap();
    // The first half of the next write fails at its sync.
    disk.fail_next_syncs(1);
    assert!(sb.write(&state(3)).is_err());
    drop(sb);
    // The process starts again and the machine did not stop: generation 3
    // reads back from the cache, though the disk does not have it.
    let mut sb = open(&disk).unwrap();
    assert_eq!(sb.state(), &state(3));
    // The next write goes over the copy the open took, and is lost too. Had
    // the open not made that copy durable, the crash would leave nothing
    // newer than generation 2, and the replica would go back on what it had
    // read.
    disk.fail_next_syncs(1);
    assert!(sb.write(&state(5)).is_err());
    drop(sb);
    disk.crash();
    assert_eq!(open(&disk).unwrap().state(), &state(3));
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
    let sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (2, state(2)));
    assert!(
        disk.durable_names(DIR).iter().any(|n| n == TWIN),
        "the open wrote over the first file while the twin it took could still be forgotten"
    );
}

/// What one seed of the soak saw happen.
#[derive(Default)]
struct Soaked {
    /// Opens that found a write that had failed on the disk after all.
    took_failed: u64,
    /// Opens that found the write that had failed lost, and went back to
    /// the state given out before it.
    went_back: u64,
}

/// Opens, crashes, restarts, writes, failed writes and failed syncs, at
/// random. No open may give out an older state or a lower generation than
/// the last one an open or a write gave out, and a state it gives out that
/// is another must be one whose write failed since. An open may give out
/// the same state at a higher generation: it writes the state it takes to
/// both copies.
fn soak(seed: u64, steps: u64) -> Soaked {
    let disk = sim(seed);
    let mut rng = Rng::new(seed ^ 0x5b5b_5b5b);
    disk.set_faults(Faults {
        sync_fail: (rng.below(2), 16),
        write_fail: (rng.below(2), 16),
        crash_keep: (rng.below(4), 3),
        crash_tear: (rng.below(3), 2),
        ..Faults::default()
    });
    let mut seen = Soaked::default();
    let mut given: Option<(u64, SuperblockState)> = None;
    // Written since, with no success reported.
    let mut tried: Vec<SuperblockState> = Vec::new();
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
                                        "{at}: the open gave out {:?} at generation {}, after \
                                         {:?} at generation {}, and no write since tried it",
                                        got.1,
                                        got.0,
                                        last.1,
                                        last.0
                                    );
                                    seen.took_failed += 1;
                                }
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
                    // Now and then a commit point alone.
                    let new = if n % 4 == 0 {
                        committed(*s.state(), n)
                    } else {
                        state(n)
                    };
                    let before = s.generation();
                    match s.write(&new) {
                        Ok(g) => {
                            assert!(g == before + 1 || g == before + 2, "{at}: generation {g}");
                            given = Some((g, new));
                            tried.clear();
                        }
                        Err(LogError::Io(_)) => tried.push(new),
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
    let mut total = Soaked::default();
    for seed in seeds {
        let seen = soak(seed, steps);
        total.took_failed += seen.took_failed;
        total.went_back += seen.went_back;
    }
    if !one {
        // Both ways a failed write can turn out were met.
        assert!(total.took_failed > 0, "no failed write was found durable");
        assert!(total.went_back > 0, "no failed write was found lost");
    }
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
    sb.write(&state(3)).unwrap();
    drop(sb);
    // Damage to the newer copy gives the older one, which holds the same
    // state, and says so.
    let newer = (generation_in(&disk, 1) > generation_in(&disk, 0)) as usize;
    assert!(disk.corrupt(DIR, name(newer), 40, 0x04));
    let sb = open(&disk).unwrap();
    assert_eq!(sb.state(), &state(3));
    assert!(sb.damaged_copy());
    drop(sb);
    // The open wrote that copy again.
    assert!(!open(&disk).unwrap().damaged_copy());
    // So does damage to the older copy, though the newer one is taken.
    let older = (generation_in(&disk, 1) < generation_in(&disk, 0)) as usize;
    assert!(disk.corrupt(DIR, name(older), 5000, 0x04));
    let sb = open(&disk).unwrap();
    assert_eq!(sb.state(), &state(3));
    assert!(sb.damaged_copy());
}

#[test]
fn damage_at_rest_to_either_copy_after_any_write_leaves_every_field_relied_on() {
    for single in [false, true] {
        for copy in 0..2 {
            for at in [
                0u64, 20, 33, 47, 70, 85, 100, 2100, 4093, 4096, 8000, 12_287,
            ] {
                let what = format!("single {single}, {}, byte {at}", name(copy));
                let disk = written(15, &state(2));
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
        let disk = written(16, &state(2));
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
            let disk = sim(17);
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
        let disk = written(18, &state(2));
        if lost_first {
            lose(&disk, SUPERBLOCK_NAME);
        }
        let before = seen(&disk);
        disk.fail_next_reads_in(DIR, 1);
        assert!(
            matches!(open(&disk), Err(LogError::Io(_))),
            "the first name lost: {lost_first}"
        );
        assert!(seen(&disk) == before, "a failed read was taken for no copy");
        // The next open reads.
        assert_eq!(open(&disk).unwrap().state(), &state(2));
    }
}

/// A copy of format `version`, 1 to 3, as the 512-byte copies of the old
/// file were laid out.
fn old_copy(version: u8, generation: u64, s: &SuperblockState) -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[0..8].copy_from_slice(b"ZRSUP\0\0\x01");
    b[7] = version;
    b[8..16].copy_from_slice(&generation.to_le_bytes());
    b[16..24].copy_from_slice(&s.cluster_id.to_le_bytes());
    b[24..28].copy_from_slice(&s.partition.to_le_bytes());
    b[32..40].copy_from_slice(&s.view.to_le_bytes());
    b[40..48].copy_from_slice(&s.voted_view.to_le_bytes());
    b[48..56].copy_from_slice(&s.commit_lsn.0.to_le_bytes());
    b[56..64].copy_from_slice(&s.commit_chain_hash.to_le_bytes());
    if version > 1 {
        b[64..72].copy_from_slice(&s.base.0.to_le_bytes());
        b[72..80].copy_from_slice(&s.base_chain_hash.to_le_bytes());
    }
    let c = crc32c(&b[..508]);
    b[508..].copy_from_slice(&c.to_le_bytes());
    b
}

#[test]
fn a_superblock_of_versions_1_to_3_stops_the_open_as_unsupported_and_is_left_byte_for_byte() {
    for version in 1..=3u8 {
        for slot in 0..2usize {
            let disk = sim(19);
            let mut old = vec![0u8; 1024];
            old[slot * 512..(slot + 1) * 512].copy_from_slice(&old_copy(
                version,
                2 + slot as u64,
                &state(2),
            ));
            put(&disk, SUPERBLOCK_NAME, &old);
            let said = refused(&disk, &format!("version {version} at {}", slot * 512));
            assert!(said.contains(&format!("version {version}")), "{said}");
            assert_eq!(bytes(&disk, 0), old);
            assert_eq!(file(&disk, 1), None, "a twin was made");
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
    for (version, len) in [(5u8, COPY), (5, 16_384), (200, 4096), (9, 24_576)] {
        let what = format!("version {version}, {len} bytes");
        // In the first file, beside a whole copy of version 4 that is newer.
        let disk = written(21, &state(2));
        put(&disk, SUPERBLOCK_NAME, &later(version, 4, len));
        put(&disk, TWIN, &v4(7, &state(3)));
        let said = refused(&disk, &what);
        assert!(
            said.contains(&format!("version {version}")),
            "{what}: {said}"
        );
        // In the twin.
        let disk = written(22, &state(2));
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
        let disk = written(23, &state(2));
        assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 7, 1 << bit));
        let sb = open(&disk).unwrap();
        assert_eq!(held(&sb), (3, state(2)), "bit {bit}");
        assert!(sb.damaged_copy());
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
        for at in (88..2048).step_by(97).chain([2047]) {
            let disk = written(24, &state(2));
            set_whole(&disk, copy, at, 0x01);
            refused(&disk, &format!("byte {at} of {}", name(copy)));
        }
    }
}

#[test]
fn the_time_of_the_incarnation_lies_at_88_to_96_and_set_stops_the_open_naming_it() {
    // A copy written holds it at zero.
    let disk = written(31, &state(2));
    for copy in 0..2 {
        assert_eq!(u64_at(&bytes(&disk, copy), 88), 0, "{}", name(copy));
    }
    for copy in 0..2 {
        for at in [88, 91, 95] {
            let disk = written(31, &state(2));
            set_whole(&disk, copy, at, 0x01);
            let said = refused(&disk, &format!("byte {at} of {}", name(copy)));
            assert!(
                said.contains("incarnation_at"),
                "byte {at} of {}: {said}",
                name(copy)
            );
        }
        // The area that must be understood starts after it.
        let disk = written(31, &state(2));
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
        let disk = written(25, &state(2));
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
    let disk = written(26, &state(2));
    lose(&disk, SUPERBLOCK_NAME);
    let sb = open(&disk).unwrap();
    assert_eq!(sb.state(), &state(2));
    assert!(sb.generation() > 0);
    drop(sb);
    // The open wrote the first file again, whole.
    assert_eq!(listed(&disk), vec![SUPERBLOCK_NAME, TWIN]);
    assert_eq!(bytes(&disk, 0).len(), COPY);
    lose(&disk, TWIN);
    assert_eq!(open(&disk).unwrap().state(), &state(2));
}

#[test]
fn only_a_write_of_the_commit_point_alone_unmarked_and_beside_a_whole_copy_goes_to_one_copy() {
    let disk = sim(27);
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
    let changes: [(&str, Change, u64); 13] = [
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
            "the mark",
            |s| SuperblockState {
                recovering: true,
                ..s
            },
            2,
        ),
        // The mark is relied on, so a marked state's writes all go to both.
        ("a commit point of a marked state", |s| committed(s, 71), 2),
        ("the same marked state", |s| s, 2),
        (
            "the mark cleared",
            |s| SuperblockState {
                recovering: false,
                ..s
            },
            2,
        ),
        ("a commit point again", |s| committed(s, 72), 1),
    ];
    for (what, change, copies) in changes {
        let next = change(s);
        let before = disk.stats_in(DIR);
        sb.write(&next).unwrap();
        assert_eq!(calls(&disk, before), (copies, copies), "{what}");
        s = next;
    }
    // After an open that wrote both copies, a commit point alone goes to
    // one.
    drop(sb);
    let mut sb = open(&disk).unwrap();
    let before = disk.stats_in(DIR);
    sb.write(&committed(s, 90)).unwrap();
    assert_eq!(calls(&disk, before), (1, 1), "after an open");
}

#[test]
fn a_start_that_took_the_newer_copy_has_written_it_to_both_before_it_returns() {
    for copy in 0..2 {
        let disk = written(28, &state(2));
        let mut sb = open(&disk).unwrap();
        let last = committed(state(2), 500);
        sb.write(&last).unwrap();
        drop(sb);
        // The newer copy holds a commit point the older one does not.
        let sb = open(&disk).unwrap();
        assert_eq!(sb.state(), &last);
        drop(sb);
        // Both hold it now: damage to either leaves it.
        assert!(disk.corrupt(DIR, name(copy), 50, 0x01));
        assert_eq!(open(&disk).unwrap().state(), &last, "{}", name(copy));
    }
}

#[test]
fn a_field_this_build_has_no_code_for_or_a_byte_zero_by_rule_set_stops_the_open_and_nothing_is_written()
 {
    let cases: Vec<(&str, usize, u8)> = vec![
        ("the store's byte at 2", 28, 2),
        ("the store's byte at 255", 28, 255),
        ("exposed", 29, 0x02),
        ("a state bit with no meaning", 29, 0x04),
        ("the last state bit", 29, 0x80),
        ("q_rec", 30, 1),
        ("byte 31", 31, 1),
        ("the incarnation", 84, 1),
        ("the incarnation's last byte", 87, 1),
        ("a group area of 1 byte", 80, 1),
        ("a group area of 8,193 bytes", 81, 0x20),
        ("a byte past the group area", 12_287, 1),
        ("a byte at the start of the group area's blocks", 4096, 1),
    ];
    for copy in 0..2 {
        for (what, at, value) in &cases {
            let disk = written(29, &state(2));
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
    // A group area that is in bounds stops `open` too: no code of this
    // build reads one.
    let disk = written(30, &state(2));
    let mut b = bytes(&disk, 0);
    b[80..84].copy_from_slice(&3u32.to_le_bytes());
    b[4096..4099].copy_from_slice(&[1, 2, 3]);
    reseal(&mut b);
    put(&disk, SUPERBLOCK_NAME, &b);
    refused(&disk, "a group area of 3 bytes");
}
