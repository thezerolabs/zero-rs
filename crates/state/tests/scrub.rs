//! Offline and background per-device scrub tests: block rot, misdirected blocks, parity blocks,
//! trailers, footer hashes, 15+1 vs 14+2 repair limits, damage mark persistence, checkpoint files,
//! transient vs persistent read failures, and rate pacing.

use std::sync::Arc;

use zero_rs_state::block::Op;
use zero_rs_state::format::{FileId, Parity, Settings, TableSettings};
use zero_rs_state::listing::{self, DamageCheck, DamageMark, Intent, Seal, SealedFile};
use zero_rs_state::merge::DeviceCounters;
use zero_rs_state::run::{BuiltRun, Reads, RunBuilder, RunSpec, RunWriter};
use zero_rs_state::scrub::{
    self, CheckpointKind, CheckpointScrubOutcome, DEFAULT_SCRUB_RATE, PartitionScrubTarget,
    RunScrubOutcome, ScrubItemOutcome, ScrubMode, ScrubStep, Scrubber,
};
use zr_io::{Clock, Dir, SimClock, SimDisk};

const BS: usize = 4096;

fn sim_disk(seed: u64) -> SimDisk {
    SimDisk::new(seed, SimClock::new(0))
}

fn key(table: u16, n: u64) -> Vec<u8> {
    let mut k = table.to_be_bytes().to_vec();
    k.extend_from_slice(&n.to_be_bytes());
    k
}

fn settings(parity: Parity) -> Settings {
    Settings {
        block_size: BS as u32,
        table_bytes: 64 * 1024,
        snapshot_every: 100,
        tier_ratio: 6,
        piece_bytes: 256 * 1024,
        parity,
        rule_version: 1,
        tables: vec![TableSettings::records(1), TableSettings::records(2)],
    }
}

fn build_rich_run(id: FileId, s: &Settings) -> BuiltRun {
    let spec = RunSpec {
        id,
        level: 1,
        last_level: false,
        last: true,
        first_position: 1,
        last_position: 500,
        inputs: Vec::new(),
    };
    let mut b = RunBuilder::with_capacity(spec, s, 256 * 1024);
    for i in 0..400u64 {
        if i == 200 {
            // Large entry spanning multiple blocks.
            b.add(Op::Put, &key(1, i * 2), &vec![0x5Au8; BS * 3 + 111])
                .unwrap();
        } else {
            b.add(Op::Put, &key(1, i * 2), &[(i as u8).wrapping_mul(7); 180])
                .unwrap();
        }
    }
    b.add_range(&key(1, 1001), &key(1, 1200)).unwrap();
    b.add(Op::Put, &key(2, 1), b"table-two").unwrap();
    b.finish().unwrap()
}

fn write_run(dir: &Arc<dyn Dir>, built: &BuiltRun) {
    let mut w = RunWriter::new(dir.clone(), Reads::Direct);
    w.write(built).unwrap();
    for c in w.finish() {
        c.outcome.unwrap();
    }
}

fn corrupt_slot(disk: &SimDisk, name: &str, slot: u32, flip_offset: usize) {
    let off = u64::from(slot) * BS as u64 + flip_offset as u64;
    assert!(disk.corrupt("runs", name, off, 0xFF));
}

/// Bit-rot in every block class (data, large entry, range, filter, index, footer, parity, and
/// zeroed trailer) is caught by the scrub and repaired byte-equal from parity without leaving
/// damage marks.
#[test]
fn rot_is_found_by_the_scrub() {
    for parity in [Parity::OneInSixteen, Parity::FourteenPlusTwo] {
        let s = settings(parity);
        let id = FileId::new(10, 1, 0).unwrap();
        let built = build_rich_run(id, &s);
        let fhash = built.footer_hash();
        let layout = built.layout;
        let name = id.file_name();

        let target_slots = [
            0u32,                             // data block
            built.footer.data_blocks,         // range deletion block
            built.footer.first_part_slot(),   // filter part
            built.footer.first_index_slot(),  // index block
            built.footer.first_footer_slot(), // footer block
            layout.content(),                 // parity block
            layout.trailer_first(),           // trailer block
        ];

        for slot in target_slots {
            let disk = sim_disk(u64::from(slot) + 1);
            let dir: Arc<dyn Dir> = disk.dir("runs");
            write_run(&dir, &built);

            if slot == layout.trailer_first() {
                // Zero the entire trailer to exercise trailer rebuild.
                let mut f = dir.open(&name).unwrap();
                let zeros = vec![0u8; layout.trailer() as usize * BS];
                f.write_at(u64::from(slot) * BS as u64, &zeros).unwrap();
                f.sync().unwrap();
            } else {
                corrupt_slot(&disk, &name, slot, 32);
            }

            // First confirm VerifyOnly detects damage and writes a damage mark without rewriting.
            let verify_out = scrub::scrub_run(
                &*dir,
                id,
                BS,
                parity,
                Some(&fhash),
                Reads::Direct,
                ScrubMode::VerifyOnly,
                true,
                None,
            );
            match verify_out {
                RunScrubOutcome::Damaged { marks, .. } => {
                    assert!(
                        marks.iter().any(|m| m.block == slot),
                        "expected mark for slot {slot} ({parity}), got {marks:?}"
                    );
                    if slot == layout.content() {
                        assert_eq!(
                            marks.iter().find(|m| m.block == slot).unwrap().check,
                            DamageCheck::Parity
                        );
                    }
                }
                other => panic!("expected Damaged in verify-only for slot {slot}, got {other:?}"),
            }
            assert!(!scrub::read_damage_marks(&*dir).unwrap().is_empty());

            // Now VerifyAndRepair fixes the file byte-equal and clears the damage mark.
            let counters = DeviceCounters::default();
            let repaired = scrub::scrub_run(
                &*dir,
                id,
                BS,
                parity,
                Some(&fhash),
                Reads::Direct,
                ScrubMode::VerifyAndRepair,
                true,
                Some(&counters),
            );
            match repaired {
                RunScrubOutcome::Repaired {
                    blocks,
                    bytes_written,
                    ..
                } => {
                    assert!(blocks.contains(&slot));
                    assert_eq!(bytes_written, built.image.len() as u64);
                    assert_eq!(counters.bytes_written(), built.image.len() as u64);
                }
                other => panic!("expected Repaired for slot {slot} ({parity}), got {other:?}"),
            }
            assert_eq!(disk.read_file("runs", &name).unwrap(), built.image);
            assert!(scrub::read_damage_marks(&*dir).unwrap().is_empty());
        }
    }
}

/// Two damaged blocks in one parity group are unrepairable under 15+1 (persisting exact damage
/// marks without overwriting the run), repaired byte-equal under 14+2, and three damaged blocks
/// in one group are unrepairable under 14+2.
#[test]
fn parity_group_limits_and_damage_marks() {
    // 15+1: 2 blocks in group 0 -> unrepairable.
    {
        let s = settings(Parity::OneInSixteen);
        let id = FileId::new(5, 0, 0).unwrap();
        let built = build_rich_run(id, &s);
        let fhash = built.footer_hash();
        let g = built.layout.groups();
        assert!(g < built.layout.content());
        let disk = sim_disk(100);
        let dir: Arc<dyn Dir> = disk.dir("runs");
        write_run(&dir, &built);
        corrupt_slot(&disk, &id.file_name(), 0, 24);
        corrupt_slot(&disk, &id.file_name(), g, 24);
        let damaged_bytes = disk.read_file("runs", &id.file_name()).unwrap();

        let out = scrub::scrub_run(
            &*dir,
            id,
            BS,
            Parity::OneInSixteen,
            Some(&fhash),
            Reads::Direct,
            ScrubMode::VerifyAndRepair,
            true,
            None,
        );
        match out {
            RunScrubOutcome::Damaged { marks, .. } => {
                let slots: Vec<u32> = marks.iter().map(|m| m.block).collect();
                assert!(slots.contains(&0) && slots.contains(&g));
            }
            other => panic!("expected unrepairable under 15+1, got {other:?}"),
        }
        assert_eq!(
            disk.read_file("runs", &id.file_name()).unwrap(),
            damaged_bytes
        );
        let persisted = scrub::read_damage_marks(&*dir).unwrap();
        assert!(
            persisted
                .iter()
                .any(|m| m.block == 0 && m.check == DamageCheck::Checksum)
        );
        assert!(
            persisted
                .iter()
                .any(|m| m.block == g && m.check == DamageCheck::Checksum)
        );
    }

    // 14+2: 2 blocks in group 0 -> repaired; 3 blocks in group 0 -> unrepairable.
    {
        let s = settings(Parity::FourteenPlusTwo);
        let id = FileId::new(6, 0, 0).unwrap();
        let built = build_rich_run(id, &s);
        let fhash = built.footer_hash();
        let g = built.layout.groups();
        assert!(2 * g < built.layout.content());
        let disk = sim_disk(101);
        let dir: Arc<dyn Dir> = disk.dir("runs");
        write_run(&dir, &built);
        corrupt_slot(&disk, &id.file_name(), 0, 24);
        corrupt_slot(&disk, &id.file_name(), g, 24);
        let out = scrub::scrub_run(
            &*dir,
            id,
            BS,
            Parity::FourteenPlusTwo,
            Some(&fhash),
            Reads::Direct,
            ScrubMode::VerifyAndRepair,
            true,
            None,
        );
        assert!(matches!(out, RunScrubOutcome::Repaired { .. }));
        assert_eq!(
            disk.read_file("runs", &id.file_name()).unwrap(),
            built.image
        );

        corrupt_slot(&disk, &id.file_name(), 0, 24);
        corrupt_slot(&disk, &id.file_name(), g, 24);
        corrupt_slot(&disk, &id.file_name(), 2 * g, 24);
        let out = scrub::scrub_run(
            &*dir,
            id,
            BS,
            Parity::FourteenPlusTwo,
            Some(&fhash),
            Reads::Direct,
            ScrubMode::VerifyAndRepair,
            true,
            None,
        );
        assert!(matches!(out, RunScrubOutcome::Damaged { .. }));
        assert_eq!(scrub::read_damage_marks(&*dir).unwrap().len(), 3);
    }
}

/// A misdirected block (valid CRC from another slot) is tagged `DamageCheck::Misplaced` and
/// rebuilt from parity; a wrong footer hash on an otherwise valid file is tagged
/// `DamageCheck::Named` and refused.
#[test]
fn misdirected_block_and_footer_hash_mismatch_are_classified() {
    let s = settings(Parity::OneInSixteen);
    let id = FileId::new(12, 0, 0).unwrap();
    let built = build_rich_run(id, &s);
    let fhash = built.footer_hash();
    let disk = sim_disk(200);
    let dir: Arc<dyn Dir> = disk.dir("runs");
    write_run(&dir, &built);

    // Copy valid slot 1 over slot 0 (good frame checksum, wrong slot number).
    let slot1 = built.image[BS..2 * BS].to_vec();
    {
        let mut f = dir.open(&id.file_name()).unwrap();
        f.write_at(0, &slot1).unwrap();
        f.sync().unwrap();
    }
    let (marks, _) = scrub::verify_run(
        &*dir,
        id,
        BS,
        Parity::OneInSixteen,
        Some(&fhash),
        Reads::Direct,
    );
    assert_eq!(
        marks,
        vec![DamageMark {
            file: id,
            block: 0,
            check: DamageCheck::Misplaced,
        }]
    );
    let repaired = scrub::scrub_run(
        &*dir,
        id,
        BS,
        Parity::OneInSixteen,
        Some(&fhash),
        Reads::Direct,
        ScrubMode::VerifyAndRepair,
        true,
        None,
    );
    assert!(matches!(repaired, RunScrubOutcome::Repaired { .. }));
    assert_eq!(
        disk.read_file("runs", &id.file_name()).unwrap(),
        built.image
    );

    // Self-consistent file checked against a different footer hash -> Named mismatch.
    let mut wrong_hash = fhash;
    wrong_hash[0] ^= 0x01;
    let out = scrub::scrub_run(
        &*dir,
        id,
        BS,
        Parity::OneInSixteen,
        Some(&wrong_hash),
        Reads::Direct,
        ScrubMode::VerifyAndRepair,
        true,
        None,
    );
    match out {
        RunScrubOutcome::Damaged { marks, .. } => {
            assert_eq!(marks.len(), 1);
            assert_eq!(marks[0].check, DamageCheck::Named);
        }
        other => panic!("expected Named damage on wrong hash, got {other:?}"),
    }
}

/// Up to two transient read errors on a block succeed via retry (`READ_TRIES = 3`); three or more
/// consecutive failures are classified as `DamageCheck::Read`.
#[test]
fn transient_read_errors_retry_and_persistent_reads_mark_damage() {
    let s = settings(Parity::OneInSixteen);
    let id = FileId::new(15, 0, 0).unwrap();
    let built = build_rich_run(id, &s);
    let fhash = built.footer_hash();
    let disk = sim_disk(250);
    let dir: Arc<dyn Dir> = disk.dir("runs");
    write_run(&dir, &built);

    disk.fail_next_reads_in("runs", 2);
    let (marks, _) = scrub::verify_run(
        &*dir,
        id,
        BS,
        Parity::OneInSixteen,
        Some(&fhash),
        Reads::Direct,
    );
    assert!(
        marks.is_empty(),
        "two transient errors should recover via retry"
    );

    disk.fail_next_reads_in("runs", 3);
    let (marks, _) = scrub::verify_run(
        &*dir,
        id,
        BS,
        Parity::OneInSixteen,
        Some(&fhash),
        Reads::Direct,
    );
    assert!(
        marks.iter().any(|m| m.check == DamageCheck::Read),
        "three consecutive read errors should report DamageCheck::Read, got {marks:?}"
    );
}

/// A single per-device `Scrubber` visits multiple partitions' runs and checkpoint files in turn,
/// obeys `scrub_rate` pacing, honors `pause`/`resume`, and catches corrupt checkpoint files.
#[test]
fn paced_device_scrubber_checks_partitions_and_checkpoints() {
    let s = settings(Parity::OneInSixteen);
    let d1 = sim_disk(301);
    let d2 = sim_disk(302);
    let dir1: Arc<dyn Dir> = d1.dir("runs");
    let dir2: Arc<dyn Dir> = d2.dir("runs");

    let id1 = FileId::new(1, 0, 0).unwrap();
    let id2 = FileId::new(2, 0, 0).unwrap();
    let r1 = build_rich_run(id1, &s);
    let r2 = build_rich_run(id2, &s);
    write_run(&dir1, &r1);
    write_run(&dir2, &r2);

    // Corrupt one block of partition 2's run.
    corrupt_slot(&d2, &id2.file_name(), 1, 40);

    // Write valid seal & intent on partition 1, and a corrupted seal on partition 2.
    let sf1 = SealedFile {
        id: id1,
        level: 1,
        len: r1.image.len() as u64,
        footer_hash: r1.footer_hash(),
    };
    let sf2 = SealedFile {
        id: id2,
        level: 1,
        len: r2.image.len() as u64,
        footer_hash: r2.footer_hash(),
    };
    let seal1 = Seal {
        settings: s.clone(),
        boundary: 1,
        position: 10,
        files: vec![sf1],
    };
    let intent1 = Intent {
        settings: s.clone(),
        boundary: 1,
        position: 10,
        places: vec![Vec::new(); 3],
        merges: Vec::new(),
        files: Vec::new(),
        pieces: Vec::new(),
        small: b"ok".to_vec(),
    };
    let mut f = dir1.create("cp1.seal").unwrap();
    f.write_at(0, &listing::file_bytes(10, &seal1.encode().unwrap()))
        .unwrap();
    f.sync().unwrap();
    let mut f = dir1.create("cp1.intent").unwrap();
    f.write_at(0, &listing::file_bytes(10, &intent1.encode().unwrap()))
        .unwrap();
    f.sync().unwrap();

    let mut bad_seal = listing::file_bytes(20, &seal1.encode().unwrap());
    let last = bad_seal.len() - 1;
    bad_seal[last] ^= 0x80;
    let mut f = dir2.create("cp2.seal").unwrap();
    f.write_at(0, &bad_seal).unwrap();
    f.sync().unwrap();

    let clock = SimClock::new(0);
    let mut scrubber = Scrubber::new(
        DEFAULT_SCRUB_RATE,
        Reads::Direct,
        ScrubMode::VerifyAndRepair,
        true,
        None,
    );
    scrubber.start_pass(vec![
        PartitionScrubTarget {
            partition: 1,
            dir: dir1.clone(),
            settings: s.clone(),
            runs: vec![sf1],
            intents: vec!["cp1.intent".into()],
            seals: vec!["cp1.seal".into()],
        },
        PartitionScrubTarget {
            partition: 2,
            dir: dir2.clone(),
            settings: s.clone(),
            runs: vec![sf2],
            intents: Vec::new(),
            seals: vec!["cp2.seal".into()],
        },
    ]);

    scrubber.pause();
    assert_eq!(scrubber.step(clock.now()), ScrubStep::Paused);
    scrubber.resume();

    let mut waits = 0usize;
    let mut items = Vec::new();
    let summary = loop {
        match scrubber.step(clock.now()) {
            ScrubStep::Paused => panic!("unexpected pause"),
            ScrubStep::Wait(ns) => {
                assert!(ns > 0);
                waits += 1;
                clock.advance(ns);
            }
            ScrubStep::Checked(item) => items.push(item),
            ScrubStep::PassComplete(stats) => break stats,
        }
    };

    assert!(
        waits >= 1,
        "32 MiB/s pacer should require waiting between files"
    );
    assert_eq!(summary.passes_completed, 1);
    assert_eq!(summary.runs_checked, 2);
    assert_eq!(summary.runs_clean, 1);
    assert_eq!(summary.runs_repaired, 1);
    assert_eq!(summary.runs_damaged, 0);
    assert_eq!(summary.checkpoints_checked, 3);
    assert_eq!(summary.checkpoints_damaged, 1);
    assert!(items.iter().any(|it| matches!(
        it,
        ScrubItemOutcome::Checkpoint {
            partition: 2,
            outcome: CheckpointScrubOutcome::Damaged {
                kind: CheckpointKind::Seal,
                ..
            }
        }
    )));
    assert_eq!(d2.read_file("runs", &id2.file_name()).unwrap(), r2.image);
}
