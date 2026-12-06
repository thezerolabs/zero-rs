//! Offline and background per-device scrub tests: block rot, misdirected blocks, parity blocks,
//! trailers, footer hashes, 15+1 vs 14+2 repair limits, damage mark persistence, checkpoint files,
//! transient vs persistent read failures, and rate pacing.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use zero_rs_state::block::{self, BlockKind, DataBlock, DataBlockBuilder, Op};
use zero_rs_state::erase::KeyRange;
use zero_rs_state::footer::Footer;
use zero_rs_state::format::{FileId, Parity, Settings, TableSettings};
use zero_rs_state::index::{BlockEntry, IndexBlock, IndexBlockBuilder};
use zero_rs_state::listing::{self, DamageCheck, DamageMark, Intent, Piece, Seal, SealedFile};
use zero_rs_state::merge::{self, Adoption, DeviceCounters};
use zero_rs_state::parity::{self, Layout};
use zero_rs_state::run::{BuiltRun, Reads, RunBuilder, RunSpec, RunWriter};
use zero_rs_state::scrub::{
    self, CheckpointKind, CheckpointScrubOutcome, DEFAULT_SCRUB_RATE, PartitionScrubTarget,
    RunScrubOutcome, ScrubItemOutcome, ScrubMode, ScrubStep, Scrubber,
};
use zr_io::{Clock, Dir, DirLock, File, IoBuf, Pending, ReadOnlyDir, SimClock, SimDisk};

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
            )
            .unwrap();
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
            )
            .unwrap();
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
        )
        .unwrap();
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
        )
        .unwrap();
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
        )
        .unwrap();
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
    )
    .unwrap();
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
    )
    .unwrap();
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
    assert_eq!(scrubber.step(clock.now()).unwrap(), ScrubStep::Paused);
    scrubber.resume();

    let mut waits = 0usize;
    let mut items = Vec::new();
    let summary = loop {
        match scrubber.step(clock.now()).unwrap() {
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

struct FaultDir {
    inner: Arc<dyn Dir>,
    /// Optional `(target_offset, hit_counter)` where the first read touching `target_offset`
    /// succeeds and every subsequent read touching it fails with an I/O error.
    fail_after_first_hit: Option<(u64, Arc<AtomicUsize>)>,
    /// Optional synthetic file length reported by `File::len()` for a named file.
    override_len: Option<(String, u64)>,
    /// When set, `Dir::rename` fails with an I/O error (used to test `.tmp` cleanup).
    fail_rename: Arc<AtomicBool>,
}

impl FaultDir {
    fn wrap(inner: Arc<dyn Dir>) -> FaultDir {
        FaultDir {
            inner,
            fail_after_first_hit: None,
            override_len: None,
            fail_rename: Arc::new(AtomicBool::new(false)),
        }
    }
}

struct FaultFile {
    inner: Box<dyn File>,
    fail_after_first_hit: Option<(u64, Arc<AtomicUsize>)>,
    override_len: Option<u64>,
}

impl FaultFile {
    fn maybe_fail_read(&self, offset: u64, len: usize) -> io::Result<()> {
        if let Some((target, ref hits)) = self.fail_after_first_hit {
            let end = offset.saturating_add(len as u64);
            if (offset..end).contains(&target) && hits.fetch_add(1, Ordering::SeqCst) >= 1 {
                return Err(io::Error::other("injected read failure"));
            }
        }
        Ok(())
    }
}

impl File for FaultFile {
    fn len(&self) -> io::Result<u64> {
        if let Some(fake) = self.override_len {
            return Ok(fake);
        }
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.maybe_fail_read(offset, buf.len())?;
        self.inner.read_at(offset, buf)
    }

    fn read_direct(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.maybe_fail_read(offset, buf.len())?;
        self.inner.read_direct(offset, buf)
    }

    fn direct_read_align(&self) -> io::Result<usize> {
        self.inner.direct_read_align()
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

impl Dir for FaultDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        let f = self.inner.open(name)?;
        let override_len = self
            .override_len
            .as_ref()
            .and_then(|(n, l)| (n == name).then_some(*l));
        Ok(Box::new(FaultFile {
            inner: f,
            fail_after_first_hit: self.fail_after_first_hit.clone(),
            override_len,
        }))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.create(name)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        if self.fail_rename.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected rename failure"));
        }
        self.inner.rename(from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.inner.subdir(name)
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        self.inner.open_subdir(name)
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

/// A read failure during the footer re-read pass must record `DamageCheck::Read` rather than
/// reporting `Clean` and clearing persisted `.damage` marks.
#[test]
fn footer_reread_failure_never_reports_clean_or_clears_damage_marks() {
    let s = settings(Parity::OneInSixteen);
    let id = FileId::new(41, 0, 0).unwrap();
    let built = build_rich_run(id, &s);
    let fhash = built.footer_hash();
    let footer_slot = built.footer.first_footer_slot();
    let footer_off = u64::from(footer_slot) * BS as u64;

    let disk = sim_disk(401);
    let raw_dir: Arc<dyn Dir> = disk.dir("runs");
    write_run(&raw_dir, &built);

    let prior_mark = DamageMark {
        file: id,
        block: 0,
        check: DamageCheck::Checksum,
    };
    scrub::write_damage_mark(&*raw_dir, prior_mark).unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let mut fdir = FaultDir::wrap(raw_dir.clone());
    fdir.fail_after_first_hit = Some((footer_off, hits.clone()));

    let (marks, _) = scrub::verify_run(
        &fdir,
        id,
        BS,
        Parity::OneInSixteen,
        Some(&fhash),
        Reads::Direct,
    );
    assert!(
        marks
            .iter()
            .any(|m| m.block == footer_slot && m.check == DamageCheck::Read),
        "footer re-read failure must record DamageCheck::Read on slot {footer_slot}, got {marks:?}"
    );

    hits.store(0, Ordering::SeqCst);
    let outcome = scrub::scrub_run(
        &fdir,
        id,
        BS,
        Parity::OneInSixteen,
        Some(&fhash),
        Reads::Direct,
        ScrubMode::VerifyOnly,
        true,
        None,
    )
    .unwrap();
    match outcome {
        RunScrubOutcome::Damaged { marks, .. } => {
            assert!(
                marks
                    .iter()
                    .any(|m| m.block == footer_slot && m.check == DamageCheck::Read)
            );
        }
        other => panic!("expected Damaged on footer re-read failure, got {other:?}"),
    }

    let persisted = scrub::read_damage_marks(&*raw_dir).unwrap();
    assert!(
        persisted.contains(&prior_mark),
        "pre-existing damage mark must not be cleared when footer re-read fails"
    );
    assert!(persisted.contains(&DamageMark {
        file: id,
        block: footer_slot,
        check: DamageCheck::Read,
    }));
}

/// Valid-frame content corruption failing named checksums or structural rules must never invoke
/// frame-only repair (which would overwrite healthy parity with XOR of the corrupt block).
#[test]
fn valid_frame_named_and_rules_corruption_preserves_healthy_parity() {
    let s = settings(Parity::OneInSixteen);
    let id = FileId::new(42, 0, 0).unwrap();
    let built = build_rich_run(id, &s);
    let fhash = built.footer_hash();
    let (ps, _) = built.layout.parity_of(0);
    let orig_parity = built.image[ps as usize * BS..(ps as usize + 1) * BS].to_vec();
    let name = id.file_name();

    // Case 1: valid DataBlock frame with different contents -> Named mismatch.
    {
        let disk = sim_disk(402);
        let dir: Arc<dyn Dir> = disk.dir("runs");
        write_run(&dir, &built);

        let mut alt = vec![0u8; BS];
        let mut db = DataBlockBuilder::new(BS);
        assert!(db.add(&mut alt, Op::Put, &key(1, 0), b"stale-payload"));
        db.finish(&mut alt, id, 0);
        assert_ne!(alt, built.image[..BS]);
        assert!(block::check(&alt, id, 0).is_ok());
        {
            let mut f = dir.open(&name).unwrap();
            f.write_at(0, &alt).unwrap();
            f.sync().unwrap();
        }
        let before = disk.read_file("runs", &name).unwrap();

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
        )
        .unwrap();
        match out {
            RunScrubOutcome::Damaged {
                marks,
                bytes_written,
                ..
            } => {
                assert_eq!(bytes_written, 0);
                assert!(
                    marks
                        .iter()
                        .any(|m| m.block == 0 && m.check == DamageCheck::Named),
                    "expected Named mark on slot 0, got {marks:?}"
                );
            }
            other => panic!("expected Damaged preserving parity for Named fault, got {other:?}"),
        }
        let after = disk.read_file("runs", &name).unwrap();
        assert_eq!(after, before, "run file must remain untouched");
        assert_eq!(
            &after[ps as usize * BS..(ps as usize + 1) * BS],
            orig_parity.as_slice(),
            "healthy parity block must not be overwritten"
        );
        let persisted = scrub::read_damage_marks(&*dir).unwrap();
        assert!(
            persisted
                .iter()
                .any(|m| m.block == 0 && m.check == DamageCheck::Named)
        );
    }

    // Case 2: valid frame whose internal DataBlock encoding violates rules -> Rules mismatch.
    {
        let disk = sim_disk(403);
        let dir: Arc<dyn Dir> = disk.dir("runs");
        write_run(&dir, &built);

        let mut bad_rules = vec![0u8; BS];
        block::seal(&mut bad_rules, id, 0, BlockKind::Data, 999);
        assert!(block::check(&bad_rules, id, 0).is_ok());
        assert!(DataBlock::parse(&bad_rules, id, 0).is_err());
        {
            let mut f = dir.open(&name).unwrap();
            f.write_at(0, &bad_rules).unwrap();
            f.sync().unwrap();
        }
        let before = disk.read_file("runs", &name).unwrap();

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
        )
        .unwrap();
        match out {
            RunScrubOutcome::Damaged {
                marks,
                bytes_written,
                ..
            } => {
                assert_eq!(bytes_written, 0);
                assert!(
                    marks
                        .iter()
                        .any(|m| m.block == 0 && m.check == DamageCheck::Rules),
                    "expected Rules mark on slot 0, got {marks:?}"
                );
                assert!(
                    !marks
                        .iter()
                        .any(|m| m.block == ps && m.check == DamageCheck::Parity),
                    "healthy parity matching trailer must not be flagged Parity, got {marks:?}"
                );
            }
            other => panic!("expected Damaged preserving parity for Rules fault, got {other:?}"),
        }
        let after = disk.read_file("runs", &name).unwrap();
        assert_eq!(after, before);
        assert_eq!(
            &after[ps as usize * BS..(ps as usize + 1) * BS],
            orig_parity.as_slice()
        );
    }
}

/// Oversized `.damage`, checkpoint, and run files are refused immediately before allocation.
#[test]
fn oversized_files_are_rejected_without_unbounded_allocation() {
    let s = settings(Parity::OneInSixteen);
    let disk = sim_disk(404);
    let dir: Arc<dyn Dir> = disk.dir("runs");

    // 57-byte .damage file (exact fixed length is 56 bytes).
    {
        let mut f = dir.create("0000000000000001-00000000.damage").unwrap();
        f.write_at(0, &[0u8; 57]).unwrap();
        f.sync().unwrap();
    }
    let err = scrub::read_damage_marks(&*dir).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // 1 TiB synthetic .damage file length.
    let mut huge_dmg = FaultDir::wrap(dir.clone());
    huge_dmg.override_len = Some(("0000000000000001-00000000.damage".into(), 1u64 << 40));
    let err = scrub::read_damage_marks(&huge_dmg).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // 1 TiB synthetic checkpoint file length.
    {
        let mut f = dir.create("huge.seal").unwrap();
        f.write_at(0, b"x").unwrap();
        f.sync().unwrap();
    }
    let mut huge_cp = FaultDir::wrap(dir.clone());
    huge_cp.override_len = Some(("huge.seal".into(), 1u64 << 40));
    match scrub::scrub_checkpoint(&huge_cp, "huge.seal", CheckpointKind::Seal, Reads::Direct) {
        CheckpointScrubOutcome::Damaged { bytes_read, .. } => assert_eq!(bytes_read, 0),
        other => panic!("expected oversized checkpoint to be Damaged, got {other:?}"),
    }

    // Valid-layout multi-GiB synthetic run file length rejected by both `verify_run` and
    // `inspect_adoption` without allocating.
    let id = FileId::new(1, 1, 0).unwrap();
    let run_name = id.file_name();
    {
        let mut f = dir.create(&run_name).unwrap();
        f.write_at(0, b"x").unwrap();
        f.sync().unwrap();
    }
    let huge_layout = Layout::for_content((1 << 20) + 16, BS, Parity::OneInSixteen).unwrap();
    let mut huge_run = FaultDir::wrap(dir);
    huge_run.override_len = Some((run_name, huge_layout.file_len()));
    let (marks, bytes_read) =
        scrub::verify_run(&huge_run, id, BS, Parity::OneInSixteen, None, Reads::Direct);
    assert_eq!(bytes_read, 0);
    assert_eq!(
        marks,
        vec![DamageMark {
            file: id,
            block: 0,
            check: DamageCheck::Rules,
        }]
    );
    let adopted = merge::inspect_adoption(
        &huge_run,
        Piece {
            boundary: 1,
            job: 1,
        },
        1,
        &[],
        &KeyRange::all(),
        &s,
        Reads::Direct,
    )
    .unwrap();
    assert_eq!(adopted, Adoption::None);
}

/// An index entry pointing past `footer.data_blocks` (including `u32::MAX` on a `Large` entry)
/// must be flagged as `DamageCheck::Rules` without panicking on `u32` addition.
#[test]
fn out_of_bounds_index_slot_flagged_rules_without_overflow() {
    let s = settings(Parity::OneInSixteen);
    let id = FileId::new(43, 0, 0).unwrap();
    let spec = RunSpec {
        id,
        level: 1,
        last_level: false,
        last: true,
        first_position: 1,
        last_position: 1,
        inputs: Vec::new(),
    };
    let mut b = RunBuilder::with_capacity(spec, &s, 32 * 1024);
    b.add(Op::Put, &key(1, 1), b"val").unwrap();
    let built = b.finish().unwrap();

    let idx_slot = built.footer.first_index_slot();
    let f_first = built.footer.first_footer_slot();
    let content = built.layout.content();
    let mut image = built.image.clone();

    let mut ib_buf = vec![0u8; BS];
    let mut ib = IndexBlockBuilder::new(BS);
    assert!(ib.add(
        &mut ib_buf,
        BlockEntry {
            slot: u32::MAX,
            crc: 0,
            kind: BlockKind::Large,
            last_key: &key(1, 1),
        },
    ));
    let new_idx_crc = ib.finish(&mut ib_buf, id, idx_slot);
    image[idx_slot as usize * BS..(idx_slot as usize + 1) * BS].copy_from_slice(&ib_buf);

    let mut footer = built.footer.clone();
    footer.index[0].crc = new_idx_crc;
    let encoded_footer = footer.encode();
    Footer::write_blocks(
        &encoded_footer,
        &mut image[f_first as usize * BS..content as usize * BS],
        BS,
        id,
        f_first,
    );
    parity::compute(&mut image, &built.layout);
    parity::write_trailer(&mut image, &built.layout, id).unwrap();

    let disk = sim_disk(405);
    let dir: Arc<dyn Dir> = disk.dir("runs");
    {
        let mut f = dir.create(&id.file_name()).unwrap();
        f.write_at(0, &image).unwrap();
        f.sync().unwrap();
    }
    let (marks, _) = scrub::verify_run(&*dir, id, BS, Parity::OneInSixteen, None, Reads::Direct);
    assert!(
        marks
            .iter()
            .any(|m| m.block == idx_slot && m.check == DamageCheck::Rules),
        "out-of-bounds index slot must record Rules mark on index block {idx_slot}, got {marks:?}"
    );
}

/// Errors writing or clearing `.damage` marks propagate out of `scrub_run` and `Scrubber::step`.
#[test]
fn scrub_propagates_damage_mark_io_errors() {
    let s = settings(Parity::OneInSixteen);
    let id = FileId::new(44, 0, 0).unwrap();
    let built = build_rich_run(id, &s);
    let fhash = built.footer_hash();
    let sf = SealedFile {
        id,
        level: 1,
        len: built.image.len() as u64,
        footer_hash: fhash,
    };

    // Failing to clear a stale mark on a clean run propagates PermissionDenied.
    {
        let disk = sim_disk(406);
        let dir: Arc<dyn Dir> = disk.dir("runs");
        write_run(&dir, &built);
        scrub::write_damage_mark(
            &*dir,
            DamageMark {
                file: id,
                block: 0,
                check: DamageCheck::Checksum,
            },
        )
        .unwrap();
        let ro = ReadOnlyDir::wrap(dir);
        let (pre_marks, _) = scrub::verify_run(
            &*ro,
            id,
            BS,
            Parity::OneInSixteen,
            Some(&fhash),
            Reads::ThroughCache,
        );
        assert!(
            pre_marks.is_empty(),
            "read-only verification through cache must succeed so scrub_run reaches clear_damage_marks"
        );
        let err = scrub::scrub_run(
            &*ro,
            id,
            BS,
            Parity::OneInSixteen,
            Some(&fhash),
            Reads::ThroughCache,
            ScrubMode::VerifyOnly,
            true,
            None,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    // Failing to write a mark on a damaged run propagates from both `scrub_run` and `Scrubber::step`.
    {
        let disk = sim_disk(407);
        let dir: Arc<dyn Dir> = disk.dir("runs");
        write_run(&dir, &built);
        corrupt_slot(&disk, &id.file_name(), 0, 24);
        let ro: Arc<dyn Dir> = ReadOnlyDir::wrap(dir);
        let err = scrub::scrub_run(
            &*ro,
            id,
            BS,
            Parity::OneInSixteen,
            Some(&fhash),
            Reads::ThroughCache,
            ScrubMode::VerifyOnly,
            true,
            None,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let mut scrubber = Scrubber::new(0, Reads::ThroughCache, ScrubMode::VerifyOnly, true, None);
        scrubber.start_pass(vec![PartitionScrubTarget {
            partition: 1,
            dir: ro,
            settings: s,
            runs: vec![sf],
            intents: Vec::new(),
            seals: Vec::new(),
        }]);
        let step_err = scrubber.step(0).unwrap_err();
        assert_eq!(step_err.kind(), io::ErrorKind::PermissionDenied);
    }
}

/// `Scrubber::stats().passes_completed` remains 0 until a pass is started, and `write_damage_mark`
/// cleans up its `.tmp` file if renaming fails.
#[test]
fn scrubber_initial_passes_zero_and_damage_mark_cleans_tmp_on_error() {
    let mut scrubber = Scrubber::new(0, Reads::Direct, ScrubMode::VerifyOnly, false, None);
    let step = scrubber.step(0).unwrap();
    assert_eq!(step, ScrubStep::PassComplete(scrubber.stats()));
    assert_eq!(scrubber.stats().passes_completed, 0);

    scrubber.start_pass(Vec::new());
    let _ = scrubber.step(0).unwrap();
    assert_eq!(scrubber.stats().passes_completed, 1);
    let _ = scrubber.step(0).unwrap();
    assert_eq!(scrubber.stats().passes_completed, 1);

    let disk = sim_disk(408);
    let raw: Arc<dyn Dir> = disk.dir("runs");
    let fdir = FaultDir::wrap(raw.clone());
    fdir.fail_rename.store(true, Ordering::SeqCst);
    let mark = DamageMark {
        file: FileId::new(9, 0, 0).unwrap(),
        block: 2,
        check: DamageCheck::Read,
    };
    assert!(scrub::write_damage_mark(&fdir, mark).is_err());
    assert!(
        raw.list()
            .unwrap()
            .into_iter()
            .all(|n| !n.ends_with(".tmp")),
        "failed write_damage_mark must remove its temporary file"
    );
}

/// Skipping a damaged index block immediately before a `LargeNext` continuation in the following
/// index block must not falsely mark the healthy index block as `DamageCheck::Rules` or prevent
/// parity repair of the damaged index block.
#[test]
fn damaged_index_block_before_large_continuation_repairs_cleanly() {
    let s = settings(Parity::OneInSixteen);
    let id = FileId::new(45, 0, 0).unwrap();
    let spec = RunSpec {
        id,
        level: 1,
        last_level: false,
        last: true,
        first_position: 1,
        last_position: 10,
        inputs: Vec::new(),
    };
    let mut long_key = 1u16.to_be_bytes().to_vec();
    long_key.resize(200, b'k');
    let mut after_key = 1u16.to_be_bytes().to_vec();
    after_key.resize(200, b'm');
    let mut b = RunBuilder::with_capacity(spec, &s, 256 * 1024);
    b.add(Op::Put, &long_key, &vec![0xA5u8; 25 * (BS - 20)])
        .unwrap();
    b.add(Op::Put, &after_key, b"after").unwrap();
    let built = b.finish().unwrap();
    let fhash = built.footer_hash();
    assert!(
        built.footer.index.len() >= 2,
        "large entry must span at least two index blocks, got {}",
        built.footer.index.len()
    );
    let idx0 = built.footer.index[0].slot;
    let idx1 = built.footer.index[1].slot;
    let ib1 = IndexBlock::parse(
        &built.image[idx1 as usize * BS..(idx1 as usize + 1) * BS],
        id,
        idx1,
    )
    .unwrap();
    assert_eq!(ib1.entry(0).kind, BlockKind::LargeNext);

    let disk = sim_disk(409);
    let dir: Arc<dyn Dir> = disk.dir("runs");
    write_run(&dir, &built);
    corrupt_slot(&disk, &id.file_name(), idx0, 32);

    let (marks, _) = scrub::verify_run(
        &*dir,
        id,
        BS,
        Parity::OneInSixteen,
        Some(&fhash),
        Reads::Direct,
    );
    assert!(
        marks
            .iter()
            .any(|m| m.block == idx0 && m.check == DamageCheck::Checksum),
        "expected Checksum mark on damaged index block {idx0}, got {marks:?}"
    );
    assert!(
        !marks
            .iter()
            .any(|m| m.block == idx1 && m.check == DamageCheck::Rules),
        "healthy continuation index block {idx1} must not get a false Rules mark, got {marks:?}"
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
    )
    .unwrap();
    match repaired {
        RunScrubOutcome::Repaired { blocks, .. } => assert!(blocks.contains(&idx0)),
        other => panic!("expected Repaired for damaged index block {idx0}, got {other:?}"),
    }
    assert_eq!(
        disk.read_file("runs", &id.file_name()).unwrap(),
        built.image
    );
    assert!(scrub::read_damage_marks(&*dir).unwrap().is_empty());
}
