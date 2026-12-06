//! The superblock on a simulated disk: two copies written in turn, crashes
//! and failed writes and syncs at every step, and damage.

use zr_base::Rng;
use zr_core::{LogError, Lsn};
use zr_io::{Faults, SimClock, SimDisk};

use zero_rs_wal::{SUPERBLOCK_NAME, Superblock, SuperblockState};

const DIR: &str = "replica";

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
    assert_eq!(bytes.len(), 1024);
    assert_eq!(&bytes[..8], b"ZRSUP\0\0\x01");
    assert_eq!(u64_at(&bytes, 8), 0);
    assert!(bytes[512..].iter().all(|b| *b == 0), "the second copy");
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
        let at = (g % 2) as usize * 512;
        assert_eq!(u64_at(&bytes, at + 8), g, "copy {}", g % 2);
        assert_eq!(u64_at(&bytes, 512 - at + 8), g - 1, "the other copy");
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
    let old = file(&disk)[512..].to_vec();
    sb.write(&state(2)).unwrap();
    sb.write(&state(3)).unwrap();
    let new = file(&disk)[512..].to_vec();
    drop(sb);
    for n in 0..=512 {
        let mut torn = new[..n].to_vec();
        torn.extend_from_slice(&old[n..]);
        set(&disk, 512, &torn);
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
    assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 512 + 300, 1));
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
    let mut copy = file(&disk)[512..].to_vec();
    copy[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    let crc = zr_base::crc32c(&copy[..508]);
    copy[508..].copy_from_slice(&crc.to_le_bytes());
    set(&disk, 512, &copy);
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
    for len in [0usize, 1, 511, 512, 1023, 1024, 1025, 2048] {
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
    assert!(disk.corrupt(DIR, SUPERBLOCK_NAME, 512 + 40, 0x04));
    let sb = open(&disk).unwrap();
    assert_eq!(held(&sb), (2, state(3)));
    assert!(sb.damaged_copy());
}
