//! Single-node WAL tests for multiple durable writes in flight (`K = 1..=16`).
//!
//! Covers all six rules (log-order answers, prefix-only durability, fail-stop
//! halt with zero retries, header-driven hole recovery on fresh and reused
//! format-5 segments with tail window rewrite, no shared write unit, and
//! drained segment rolls / first-after-open writes), configuration bounds,
//! lowering `K` across crash, the shared writeback-error cursor hazard, and
//! exact padding bytes written per command at 4 KiB and 16 KiB write units.

#![forbid(unsafe_code)]

use std::io;
use std::sync::Arc;

use zr_base::Rng;
use zr_core::{Log, LogError, Lsn, OpenCut, Records};
use zr_io::{Dir, DirLock, Faults, File, Pending, SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig, scan_copied_segment};

const DIR: &str = "wal";
const SECRET: LogSecret = LogSecret::new(0x12c2_0000_cafe_babe);
const SEG_HEADER: usize = 64;
const FRAME_HEADER: usize = 48;

fn clean_faults() -> Faults {
    Faults {
        latency: (20_000, 200_000),
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        crash_scramble: (0, 1),
        ..Faults::default()
    }
}

fn recs(payloads: &[&[u8]]) -> Records {
    let mut r = Records::new();
    for p in payloads {
        r.push(p);
    }
    r
}

fn open_k(
    disk: &SimDisk,
    segment_size: u64,
    reuse_segments: usize,
    k: usize,
) -> Result<Wal, LogError> {
    let base = disk.dir(DIR);
    let dir: Arc<dyn Dir> = if k > 1 {
        base.writes_in_flight(k).map_err(LogError::Io)?
    } else {
        base
    };
    Wal::open_with_secret(
        dir,
        WalConfig {
            segment_size,
            reuse_segments,
            writes_in_flight: k,
        },
        SECRET,
    )
}

fn append_sync(wal: &mut Wal, clock: &SimClock, payload: &[u8]) -> Result<Lsn, LogError> {
    wal.begin_append(&recs(&[payload]))?;
    loop {
        if let Some(res) = wal.poll_append() {
            return res;
        }
        clock.advance(50_000);
    }
}

fn replay_all(wal: &mut Wal) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let first = wal.first();
    wal.replay(first, &mut |_, p| {
        out.push(p.to_vec());
        Ok(())
    })
    .unwrap();
    out
}

fn is_live_seg(disk: &SimDisk, name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".seg") else {
        return false;
    };
    let Ok(file_seq) = stem.parse::<u64>() else {
        return false;
    };
    disk.read_file(DIR, name).is_some_and(|b| {
        b.len() >= SEG_HEADER
            && b[..5] == *b"ZRWAL"
            && u64::from_le_bytes(b[8..16].try_into().unwrap()) == file_seq
    })
}

fn latest_seg_name(disk: &SimDisk) -> String {
    let mut segs: Vec<String> = disk
        .durable_names(DIR)
        .into_iter()
        .filter(|n| is_live_seg(disk, n))
        .collect();
    segs.sort();
    segs.pop().expect("at least one active segment file")
}

#[test]
fn config_bounds_unit_one_cap_and_k1_zero_flags() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(1, clock.clone());
    disk.set_write_unit(4096);

    for bad in [0usize, 17, 100] {
        let err = Wal::open_with_secret(
            disk.dir(DIR),
            WalConfig {
                segment_size: 64 * 1024,
                writes_in_flight: bad,
                ..WalConfig::default()
            },
            SECRET,
        )
        .err()
        .expect("out-of-range writes_in_flight must fail");
        match err {
            LogError::Io(e) => {
                assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
                assert!(
                    e.to_string().contains("writes_in_flight"),
                    "error should name writes_in_flight: {e}"
                );
            }
            other => panic!("expected InvalidInput Io error, got {other:?}"),
        }
    }

    // Without write-unit padding (align == 1), concurrency stays capped at 1.
    let disk_u1 = SimDisk::new(2, SimClock::new(0));
    disk_u1.set_write_unit(1);
    let wal_u1 = open_k(&disk_u1, 64 * 1024, 0, 4).unwrap();
    assert_eq!(wal_u1.appends_in_flight(), 1);
    drop(wal_u1);

    // At K = 1, the low 16 flag bits remain zero on every batch header.
    let mut wal = open_k(&disk, 64 * 1024, 0, 1).unwrap();
    assert_eq!(wal.appends_in_flight(), 1);
    for i in 0..4u8 {
        append_sync(&mut wal, &clock, &[i; 64]).unwrap();
    }
    wal.close().unwrap();
    let seg = disk.read_file(DIR, "0000000001.seg").unwrap();
    let mut off = SEG_HEADER;
    for _ in 0..4 {
        assert_eq!(&seg[off + 40..off + 42], &[0, 0]);
        let body_len = u32::from_le_bytes(seg[off + 32..off + 36].try_into().unwrap()) as usize;
        let pad = u16::from_le_bytes(seg[off + 42..off + 44].try_into().unwrap()) as usize;
        off += FRAME_HEADER + body_len + pad;
    }
}

#[test]
fn rule1_order_and_rule2_prefix_with_out_of_order_completions() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(11, clock.clone());
    disk.set_faults(clean_faults());
    disk.set_write_unit(4096);

    let mut wal = open_k(&disk, 256 * 1024, 0, 4).unwrap();
    assert_eq!(wal.appends_in_flight(), 4);

    // First batch after open runs alone.
    assert_eq!(append_sync(&mut wal, &clock, b"b0").unwrap(), Lsn(1));

    // Script reverse completion order for the next 4 batches.
    disk.push_next_op_times(10_000, 400_000);
    disk.push_next_op_times(10_000, 300_000);
    disk.push_next_op_times(10_000, 200_000);
    disk.push_next_op_times(10_000, 100_000);
    wal.begin_append(&recs(&[b"b1"])).unwrap();
    wal.begin_append(&recs(&[b"b2"])).unwrap();
    wal.begin_append(&recs(&[b"b3"])).unwrap();
    wal.begin_append(&recs(&[b"b4"])).unwrap();
    assert!(matches!(
        wal.begin_append(&recs(&[b"b5"])),
        Err(LogError::Busy)
    ));

    // Batches 4, 3, and 2 complete on disk while batch 1 is still pending.
    for step in [150_000u64, 100_000, 100_000] {
        clock.advance(step);
        assert!(wal.poll_append().is_none(), "oldest batch not done yet");
        assert_eq!(wal.durable(), Lsn(1), "durable must not jump a pending gap");
        assert!(matches!(
            wal.begin_append(&recs(&[b"b5"])),
            Err(LogError::Busy)
        ));
    }

    // Once batch 1 finishes, all 4 drain strictly in log order.
    clock.advance(200_000);
    for expected in 2..=5u64 {
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(expected));
        assert_eq!(wal.durable(), Lsn(expected));
    }
    assert!(wal.poll_append().is_none());
    assert!(wal.retained_buffers() <= 4);

    let stats = disk.stats_in(DIR);
    assert_eq!(stats.shared_unit_writes, 0);
    assert_eq!(stats.most_writes_in_flight, 4);
    assert!(stats.out_of_order_completions >= 3, "{stats:?}");

    // Randomized out-of-order run of 40 batches.
    let mut rng = Rng::new(77);
    let mut model = vec![
        b"b0".to_vec(),
        b"b1".to_vec(),
        b"b2".to_vec(),
        b"b3".to_vec(),
        b"b4".to_vec(),
    ];
    let mut pending = 0usize;
    let mut last_done = Lsn(5);
    for i in 0..40usize {
        let mut payload = vec![0u8; 32 + (rng.below(256) as usize)];
        rng.fill(&mut payload);
        payload[0] = i as u8;
        let r = recs(&[&payload]);
        loop {
            match wal.begin_append(&r) {
                Ok(()) => {
                    pending += 1;
                    model.push(payload);
                    break;
                }
                Err(LogError::Busy) => {
                    clock.advance(25_000);
                    while let Some(res) = wal.poll_append() {
                        let done = res.unwrap();
                        assert_eq!(done, Lsn(last_done.0 + 1));
                        last_done = done;
                        pending -= 1;
                    }
                }
                Err(e) => panic!("unexpected error: {e:?}"),
            }
        }
    }
    while pending > 0 {
        clock.advance(25_000);
        while let Some(res) = wal.poll_append() {
            let done = res.unwrap();
            assert_eq!(done, Lsn(last_done.0 + 1));
            last_done = done;
            pending -= 1;
        }
    }
    assert_eq!(replay_all(&mut wal), model);
    assert_eq!(disk.stats_in(DIR).shared_unit_writes, 0);
    assert!(wal.retained_buffers() <= 4);
}

#[test]
fn rule3_failed_middle_write_and_sync_halt_without_retry() {
    for fail_sync in [false, true] {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(31 + u64::from(fail_sync), clock.clone());
        disk.set_faults(clean_faults());
        disk.set_write_unit(4096);

        let mut wal = open_k(&disk, 256 * 1024, 0, 4).unwrap();
        assert_eq!(append_sync(&mut wal, &clock, b"seed").unwrap(), Lsn(1));

        // Batch 1 succeeds, batch 2 fails its write or sync, batch 3 completes fast.
        disk.push_next_op_times(10_000, 100_000);
        disk.push_next_op_times(10_000, 120_000);
        disk.push_next_op_times(10_000, 20_000);
        wal.begin_append(&recs(&[b"ok1"])).unwrap();
        if fail_sync {
            disk.fail_next_syncs_in(DIR, 1);
        } else {
            disk.fail_next_writes_in(DIR, 1);
        }
        wal.begin_append(&recs(&[b"bad2"])).unwrap();
        wal.begin_append(&recs(&[b"later3"])).unwrap();

        clock.advance(500_000);
        if fail_sync {
            // Op 2's failed sync covers op 1 because op 1 landed at t=10_000 <= 10_000,
            // so op 1 itself returns the writeback error or completes depending on
            // landing order; either way nothing at or after bad2 is ever answered.
            let first = wal.poll_append().unwrap();
            if let Ok(lsn) = first {
                assert_eq!(lsn, Lsn(2));
                assert!(wal.poll_append().unwrap().is_err());
                assert_eq!(wal.durable(), Lsn(2));
            } else {
                assert_eq!(wal.durable(), Lsn(1));
            }
        } else {
            assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(2));
            assert!(wal.poll_append().unwrap().is_err());
            assert_eq!(wal.durable(), Lsn(2));
        }

        assert!(wal.is_stopped(), "fail_sync={fail_sync}: log must halt");
        let frozen = disk.stats_in(DIR);
        assert!(
            wal.poll_append().is_none(),
            "batch after failed middle write must never be answered"
        );
        assert!(matches!(
            wal.begin_append(&recs(&[b"after"])),
            Err(LogError::Stopped)
        ));
        clock.advance(500_000);
        assert!(wal.poll_append().is_none());
        let after = disk.stats_in(DIR);
        assert_eq!(after.writes, frozen.writes, "zero retries after halt");
        assert_eq!(after.syncs, frozen.syncs, "zero sync retries after halt");
    }
}

#[test]
fn rule4_recovery_after_hole_fresh_and_reused_and_no_resurrection() {
    for reuse in [0usize, 4] {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(100 + reuse as u64, clock.clone());
        disk.set_faults(clean_faults());
        disk.set_write_unit(4096);

        let seg_size = 32 * 1024;
        let mut wal = open_k(&disk, seg_size, reuse, 4).unwrap();
        let mut model = Vec::new();
        let mut next_id = 0u32;
        let make_payload = |id: u32| -> Vec<u8> {
            let mut v = vec![(id & 0xff) as u8; 128];
            v[..4].copy_from_slice(&id.to_le_bytes());
            v
        };

        if reuse > 0 {
            // Fill segs 1 and 2 (8 batches of 4 KiB each), roll to seg 3, release
            // segs 1 and 2 into the pool, fill seg 3, then roll into reused seg 4.
            for _ in 0..17 {
                let p = make_payload(next_id);
                next_id += 1;
                append_sync(&mut wal, &clock, &p).unwrap();
                model.push(p);
            }
            wal.release_before(Lsn(17)).unwrap();
            model.drain(..16);
            // Fill seg 3 (7 more) and pre-prepared fresh seg 4 (8), whose roll
            // pulls a pooled file for reused seg 5, then write seg 5's first batch.
            for _ in 0..16 {
                let p = make_payload(next_id);
                next_id += 1;
                append_sync(&mut wal, &clock, &p).unwrap();
                model.push(p);
            }
            let seg_name = latest_seg_name(&disk);
            let seg_bytes = disk.read_file(DIR, &seg_name).unwrap();
            assert_eq!(seg_bytes[56], 1, "expected reused kind-1 active segment");
        } else {
            let p = make_payload(next_id);
            next_id += 1;
            append_sync(&mut wal, &clock, &p).unwrap();
            model.push(p);
        }

        let base_last = wal.last();
        let hole_payload = make_payload(next_id);
        let later_a = make_payload(next_id + 1);
        let later_b = make_payload(next_id + 2);

        // Leave the hole batch unlanded while later_a and later_b sync durable.
        disk.push_next_op_times(500_000, 500_000);
        disk.push_next_op_times(10_000, 20_000);
        disk.push_next_op_times(10_000, 20_000);
        wal.begin_append(&recs(&[&hole_payload])).unwrap();
        wal.begin_append(&recs(&[&later_a])).unwrap();
        wal.begin_append(&recs(&[&later_b])).unwrap();

        clock.advance(100_000);
        assert!(wal.poll_append().is_none());
        assert_eq!(wal.durable(), base_last);

        let seg_name = latest_seg_name(&disk);
        drop(wal);
        disk.crash();

        // Confirm later_a and later_b actually landed past the hole before reopen.
        let crashed = disk.read_file(DIR, &seg_name).unwrap();
        let later_a_off = 2 * 4096;
        let later_b_off = 3 * 4096;
        assert_eq!(
            u64::from_le_bytes(
                crashed[later_a_off + 8..later_a_off + 16]
                    .try_into()
                    .unwrap()
            ),
            base_last.0 + 2,
            "reuse={reuse}: later_a must be present on disk past the hole"
        );
        assert_eq!(
            u64::from_le_bytes(
                crashed[later_b_off + 8..later_b_off + 16]
                    .try_into()
                    .unwrap()
            ),
            base_last.0 + 3,
            "reuse={reuse}: later_b must be present on disk past the hole"
        );

        // Reopen with K lowered to 1: recovery reads flags from disk, never cfg.
        let mut reopened = open_k(&disk, seg_size, reuse, 1).unwrap();
        assert_eq!(reopened.last(), base_last);
        assert_eq!(replay_all(&mut reopened), model);
        // The open says what it cut off past the hole: later_a and later_b,
        // never acknowledged here.
        assert_eq!(
            reopened.cut_at_open(),
            Some(OpenCut::new(
                Lsn(base_last.0 + 1),
                2,
                Lsn(base_last.0 + 2),
                Lsn(base_last.0 + 3)
            )),
            "reuse={reuse}"
        );

        // Tail past base_last was wiped so orphaned batches cannot resurrect.
        let wiped = disk.read_file(DIR, &seg_name).unwrap();
        assert!(
            wiped[4096..].iter().all(|&b| b == 0),
            "reuse={reuse}: tail past hole must be wiped to zero"
        );

        // Re-append the exact same bytes as the missing batch, crash, and reopen.
        assert_eq!(
            append_sync(&mut reopened, &clock, &hole_payload).unwrap(),
            Lsn(base_last.0 + 1)
        );
        model.push(hole_payload);
        drop(reopened);
        disk.crash();

        let mut after = open_k(&disk, seg_size, reuse, 4).unwrap();
        assert_eq!(after.last(), Lsn(base_last.0 + 1));
        assert_eq!(replay_all(&mut after), model);
        assert_eq!(after.cut_at_open(), None, "reuse={reuse}");
    }
}

/// Damage at rest to any of the last `K` acknowledged batches, each begun
/// while the ones before it were in flight, after a stop without a close in
/// order: the open cannot tell it from a crash with those writes in flight,
/// so it cuts the damaged batch off with every acknowledged batch after it.
/// It reports the cut with the positions it discarded, except for the very
/// last batch, after which there is nothing to discard: the cases of
/// docs/GUARANTEES.md, the fifth among them.
#[test]
fn damage_to_one_of_the_last_acknowledged_batches_is_cut_and_the_cut_is_reported() {
    const K: u64 = 4;
    // Each kind of damage at rest, at the batch's offset: a flipped byte in its
    // body, zeros over its unit, and noise over its header.
    #[derive(Clone, Copy, Debug)]
    enum Damage {
        Body,
        Zeros,
        Noise,
    }
    for damage in [Damage::Body, Damage::Zeros, Damage::Noise] {
        for d in 0..K {
            let clock = SimClock::new(0);
            let disk = SimDisk::new(400 + d, clock.clone());
            disk.set_faults(clean_faults());
            disk.set_write_unit(4096);

            let mut wal = open_k(&disk, 64 * 1024, 0, K as usize).unwrap();
            append_sync(&mut wal, &clock, b"b0").unwrap();
            // K appends overlap: each begins while those before it are in
            // flight. All of them are acknowledged, in order.
            for j in 0..K {
                let body = format!("b{}-body", j + 1);
                wal.begin_append(&recs(&[body.as_bytes()])).unwrap();
            }
            clock.advance(500_000);
            for j in 0..K {
                assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(2 + j));
            }
            drop(wal);

            // The acknowledged batch at position 2 + d starts at 4096 * (d + 1).
            let at = 4096 * (d + 1);
            match damage {
                Damage::Body => {
                    assert!(disk.corrupt(DIR, "0000000001.seg", at + FRAME_HEADER as u64, 0xff));
                }
                Damage::Zeros | Damage::Noise => {
                    let bytes = match damage {
                        Damage::Zeros => vec![0u8; 4096],
                        _ => vec![0x5a; 512],
                    };
                    let mut f = disk.dir(DIR).open("0000000001.seg").unwrap();
                    f.write_at(at, &bytes).unwrap();
                    f.sync().unwrap();
                }
            }

            let cut = Lsn(2 + d);
            let mut reopened = open_k(&disk, 64 * 1024, 0, K as usize).unwrap();
            assert_eq!(reopened.last(), Lsn(cut.0 - 1), "{damage:?} at {cut}");
            let mut kept = vec![b"b0".to_vec()];
            kept.extend((1..=d).map(|j| format!("b{j}-body").into_bytes()));
            assert_eq!(replay_all(&mut reopened), kept, "{damage:?} at {cut}");
            let after = K - 1 - d;
            let expected =
                (after > 0).then(|| OpenCut::new(cut, after, Lsn(cut.0 + 1), Lsn(K + 1)));
            assert_eq!(reopened.cut_at_open(), expected, "{damage:?} at {cut}");
        }
    }
}

#[test]
fn rule4_torn_body_and_noise_hole_recover_while_durable_hole_refuses() {
    // Sub-case 1: a bad body (sealed header with k=3, corrupt body CRC) at
    // position 2, followed by the whole batch at position 3, which began while
    // position 2 was in flight (c=1). Positions 2 and 3 had both been
    // acknowledged: each was polled durable before the log was dropped. The
    // byte flipped afterwards is damage at rest, but the bytes are those of a
    // crash that tore position 2 while position 3 landed, so the open cuts
    // both acknowledged batches off, ends the log at position 1, and reports
    // the cut: the fifth case of docs/GUARANTEES.md.
    {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(201, clock.clone());
        disk.set_faults(clean_faults());
        disk.set_write_unit(4096);

        let mut wal = open_k(&disk, 64 * 1024, 0, 4).unwrap();
        append_sync(&mut wal, &clock, b"b0").unwrap();
        wal.begin_append(&recs(&[b"b1-body"])).unwrap();
        wal.begin_append(&recs(&[b"b2-body"])).unwrap();
        clock.advance(500_000);
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(2));
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(3));
        drop(wal);

        // Flip a byte inside the body of position 2 (at offset 4096 +
        // FRAME_HEADER), with position 3 whole at 8192.
        assert!(disk.corrupt(DIR, "0000000001.seg", 4096 + FRAME_HEADER as u64, 0xff));
        let mut reopened = open_k(&disk, 64 * 1024, 0, 1).unwrap();
        assert_eq!(reopened.last(), Lsn(1));
        assert_eq!(replay_all(&mut reopened), vec![b"b0".to_vec()]);
        assert_eq!(
            reopened.cut_at_open(),
            Some(OpenCut::new(Lsn(2), 1, Lsn(3), Lsn(3))),
            "the cut of acknowledged positions 2 and 3 is reported"
        );
    }

    // Sub-case 2: noise over the header of position 2, with position 3 (c=1)
    // whole after it. Both had been acknowledged; the noise looks like what a
    // disk that writes in blocks leaves of a torn write, so both are cut off
    // and the cut is reported.
    {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(202, clock.clone());
        disk.set_faults(clean_faults());
        disk.set_write_unit(4096);

        let mut wal = open_k(&disk, 64 * 1024, 0, 4).unwrap();
        append_sync(&mut wal, &clock, b"b0").unwrap();
        wal.begin_append(&recs(&[b"b1"])).unwrap();
        wal.begin_append(&recs(&[b"b2"])).unwrap();
        clock.advance(500_000);
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(2));
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(3));
        drop(wal);

        let mut f = disk.dir(DIR).open("0000000001.seg").unwrap();
        f.write_at(4096, &[0x5a; 512]).unwrap();
        f.sync().unwrap();
        drop(f);

        let mut reopened = open_k(&disk, 64 * 1024, 0, 1).unwrap();
        assert_eq!(reopened.last(), Lsn(1));
        assert_eq!(replay_all(&mut reopened), vec![b"b0".to_vec()]);
        assert_eq!(
            reopened.cut_at_open(),
            Some(OpenCut::new(Lsn(2), 1, Lsn(3), Lsn(3))),
            "the cut of acknowledged positions 2 and 3 is reported"
        );
    }

    // Sub-case 3: Sequential durable batches (c=0, k=3): zeroing batch 1 is a
    // durable hole and MUST be refused with LogError::Corrupt.
    {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(203, clock.clone());
        disk.set_faults(clean_faults());
        disk.set_write_unit(4096);

        let mut wal = open_k(&disk, 64 * 1024, 0, 4).unwrap();
        for b in [b"b0", b"b1", b"b2"] {
            append_sync(&mut wal, &clock, b).unwrap();
        }
        drop(wal);

        let mut f = disk.dir(DIR).open("0000000001.seg").unwrap();
        f.write_at(4096, &[0u8; 4096]).unwrap();
        f.sync().unwrap();
        drop(f);

        assert!(matches!(
            open_k(&disk, 64 * 1024, 0, 4),
            Err(LogError::Corrupt { .. })
        ));
    }

    // Sub-case 4: Batch 2 began while batch 1 was in flight (c=1), batch 1
    // finished, then batch 3 began while only batch 2 was in flight (c=1).
    // Zeroing batch 1 leaves [c=1, c=1], proving batch 1 was durable before
    // batch 3 started -> MUST be refused with LogError::Corrupt.
    {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(204, clock.clone());
        disk.set_faults(clean_faults());
        disk.set_write_unit(4096);

        let mut wal = open_k(&disk, 64 * 1024, 0, 4).unwrap();
        append_sync(&mut wal, &clock, b"b0").unwrap();
        disk.push_next_op_times(10_000, 50_000);
        disk.push_next_op_times(10_000, 200_000);
        wal.begin_append(&recs(&[b"b1"])).unwrap(); // c=0
        wal.begin_append(&recs(&[b"b2"])).unwrap(); // c=1
        clock.advance(60_000);
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(2)); // b1 durable
        wal.begin_append(&recs(&[b"b3"])).unwrap(); // c=1 (only b2 in flight)
        clock.advance(400_000);
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(3));
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(4));
        drop(wal);

        let mut f = disk.dir(DIR).open("0000000001.seg").unwrap();
        f.write_at(4096, &[0u8; 4096]).unwrap();
        f.sync().unwrap();
        drop(f);

        assert!(matches!(
            open_k(&disk, 64 * 1024, 0, 4),
            Err(LogError::Corrupt { .. })
        ));
    }

    // Sub-case 5: After a clean close in order (`closed` record present),
    // zeroing an earlier overlapping batch `b1` (even when `b2` has c=1) is
    // damage at rest and MUST be refused with LogError::Corrupt.
    {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(205, clock.clone());
        disk.set_faults(clean_faults());
        disk.set_write_unit(4096);

        let mut wal = open_k(&disk, 64 * 1024, 0, 4).unwrap();
        append_sync(&mut wal, &clock, b"b0").unwrap();
        wal.begin_append(&recs(&[b"b1"])).unwrap(); // c=0
        wal.begin_append(&recs(&[b"b2"])).unwrap(); // c=1
        clock.advance(500_000);
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(2));
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(3));
        wal.close().unwrap();

        let mut f = disk.dir(DIR).open("0000000001.seg").unwrap();
        f.write_at(4096, &[0u8; 4096]).unwrap();
        f.sync().unwrap();
        drop(f);

        assert!(matches!(
            open_k(&disk, 64 * 1024, 0, 4),
            Err(LogError::Corrupt { .. })
        ));
    }
}

#[test]
fn rule4_padding_in_window_zeroed_and_before_window_refused() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(301, clock.clone());
    disk.set_faults(clean_faults());
    disk.set_write_unit(4096);

    let mut wal = open_k(&disk, 64 * 1024, 0, 4).unwrap();
    append_sync(&mut wal, &clock, b"b0").unwrap(); // offset 64..4096, c=0
    wal.begin_append(&recs(&[b"b1"])).unwrap(); // offset 4096..8192, c=0
    wal.begin_append(&recs(&[b"b2"])).unwrap(); // offset 8192..12288, c=1
    wal.begin_append(&recs(&[b"b3"])).unwrap(); // offset 12288..16384, c=2
    clock.advance(500_000);
    for lsn in 2..=4 {
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(lsn));
    }
    drop(wal);

    // Dirty batch 1's padding (inside in-flight window [1..=3]): accepted and zeroed.
    assert!(disk.corrupt(DIR, "0000000001.seg", 8191, 0xaa));
    let mut reopened = open_k(&disk, 64 * 1024, 0, 4).unwrap();
    assert_eq!(
        replay_all(&mut reopened),
        vec![
            b"b0".to_vec(),
            b"b1".to_vec(),
            b"b2".to_vec(),
            b"b3".to_vec()
        ]
    );
    let after = disk.read_file(DIR, "0000000001.seg").unwrap();
    assert_eq!(after[8191], 0, "window padding must be zeroed on rewrite");
    drop(reopened);

    // Dirty batch 0's padding (before the window [1..=3]): refused as Corrupt.
    assert!(disk.corrupt(DIR, "0000000001.seg", 4095, 0x55));
    assert!(matches!(
        open_k(&disk, 64 * 1024, 0, 4),
        Err(LogError::Corrupt { .. })
    ));
}

#[test]
fn rule4_interrupted_window_rewrite_survives_via_settle_copy() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(309, clock.clone());
    disk.set_faults(Faults {
        crash_tear_block: (1, 1),
        ..clean_faults()
    });
    disk.set_write_unit(4096);

    let mut wal = open_k(&disk, 64 * 1024, 0, 4).unwrap();
    append_sync(&mut wal, &clock, b"b0").unwrap();
    wal.begin_append(&recs(&[b"b1"])).unwrap();
    wal.begin_append(&recs(&[b"b2"])).unwrap();
    wal.begin_append(&recs(&[b"b3"])).unwrap();
    clock.advance(500_000);
    for lsn in 2..=4 {
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(lsn));
    }
    drop(wal);

    // Force a tail window rewrite spanning 4096..16384 and fail mid-rewrite on
    // the segment file after settle.new has been written.
    assert!(disk.corrupt(DIR, "0000000001.seg", 8191, 0xcc));
    disk.fail_write_of(DIR, "0000000001.seg", 4096, 0);
    assert!(open_k(&disk, 64 * 1024, 0, 4).is_err());
    disk.crash();

    // Reopen recovers all four acknowledged batches from the settle copy.
    let mut recovered = open_k(&disk, 64 * 1024, 0, 4).unwrap();
    assert_eq!(
        replay_all(&mut recovered),
        vec![
            b"b0".to_vec(),
            b"b1".to_vec(),
            b"b2".to_vec(),
            b"b3".to_vec()
        ]
    );
    let after = disk.read_file(DIR, "0000000001.seg").unwrap();
    assert_eq!(after[8191], 0);
}

#[test]
fn rule4_lost_first_sector_on_k4_fresh_segment_is_refused() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(315, clock.clone());
    disk.set_faults(clean_faults());
    disk.set_write_unit(4096);

    let mut wal = open_k(&disk, 64 * 1024, 0, 4).unwrap();
    append_sync(&mut wal, &clock, b"b0").unwrap();
    wal.begin_append(&recs(&[b"b1"])).unwrap();
    wal.begin_append(&recs(&[b"b2"])).unwrap();
    clock.advance(500_000);
    wal.poll_append().unwrap().unwrap();
    wal.poll_append().unwrap().unwrap();
    drop(wal);

    // Zero the first sector (losing the segment header while k=3 batches remain).
    let mut f = disk.dir(DIR).open("0000000001.seg").unwrap();
    f.write_at(0, &[0u8; 512]).unwrap();
    f.sync().unwrap();
    drop(f);

    assert!(matches!(
        open_k(&disk, 64 * 1024, 0, 4),
        Err(LogError::Corrupt { .. })
    ));
}

#[test]
fn rule5_and_rule6_rolls_and_first_after_open_drain_with_valid_flags() {
    for reuse in [0usize, 2] {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(400 + reuse as u64, clock.clone());
        disk.set_faults(clean_faults());
        disk.set_write_unit(4096);

        // 24 KiB holds 6 aligned 4 KiB batches per segment.
        let seg_size = 24 * 1024;
        let mut wal = open_k(&disk, seg_size, reuse, 4).unwrap();

        // First append after open runs alone: a second returns Busy while it flies.
        wal.begin_append(&recs(&[b"first"])).unwrap();
        assert!(matches!(
            wal.begin_append(&recs(&[b"second"])),
            Err(LogError::Busy)
        ));
        assert!(matches!(wal.close(), Err(LogError::Busy)));
        clock.advance(500_000);
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(1));

        let mut model = vec![b"first".to_vec()];
        let mut pending = 0usize;
        let mut last_done = Lsn(1);
        for i in 1..40u32 {
            let payload = format!("rec-{i:04}").into_bytes();
            let r = recs(&[&payload]);
            loop {
                match wal.begin_append(&r) {
                    Ok(()) => {
                        pending += 1;
                        model.push(payload);
                        break;
                    }
                    Err(LogError::Busy) => {
                        assert!(pending > 0);
                        clock.advance(40_000);
                        while let Some(res) = wal.poll_append() {
                            let done = res.unwrap();
                            assert_eq!(done, Lsn(last_done.0 + 1));
                            last_done = done;
                            pending -= 1;
                        }
                    }
                    Err(e) => panic!("unexpected error: {e:?}"),
                }
            }
            if reuse > 0 && i == 14 {
                while pending > 0 {
                    clock.advance(40_000);
                    while let Some(res) = wal.poll_append() {
                        last_done = res.unwrap();
                        pending -= 1;
                    }
                }
                wal.release_before(Lsn(13)).unwrap();
                model.drain(..12);
            }
        }
        while pending > 0 {
            clock.advance(40_000);
            while let Some(res) = wal.poll_append() {
                last_done = res.unwrap();
                pending -= 1;
            }
        }
        assert!(wal.segments() >= 3);
        wal.close().unwrap();

        let stats = disk.stats_in(DIR);
        assert_eq!(stats.shared_unit_writes, 0);
        assert!(stats.most_writes_in_flight >= 2, "{stats:?}");

        // Inspect every live batch header across all surviving segments.
        // Reused segments retain stale bytes past their last live batch until
        // overwritten or recovered, so track each segment's starting LSN and
        // assert we visit every single surviving record.
        let mut segs: Vec<String> = disk
            .durable_names(DIR)
            .into_iter()
            .filter(|n| is_live_seg(&disk, n))
            .collect();
        segs.sort();
        let mut total_inspected = 0usize;
        for (seg_idx, name) in segs.iter().enumerate() {
            let bytes = disk.read_file(DIR, name).unwrap();
            let seg_first = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
            let next_seg_first = segs.get(seg_idx + 1).map(|next_name| {
                let nb = disk.read_file(DIR, next_name).unwrap();
                u64::from_le_bytes(nb[16..24].try_into().unwrap())
            });
            let end_lsn = next_seg_first.unwrap_or(last_done.0 + 1);
            let mut expected_lsn = seg_first;
            let mut off = SEG_HEADER;
            let mut idx = 0usize;
            while expected_lsn < end_lsn && off + FRAME_HEADER <= bytes.len() {
                let count = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap());
                let first = u64::from_le_bytes(bytes[off + 8..off + 16].try_into().unwrap());
                assert_eq!(
                    first, expected_lsn,
                    "{name} batch {idx} at {off}: unexpected first LSN"
                );
                assert!(count > 0, "{name} batch {idx} must have non-zero count");
                let low = bytes[off + 40];
                let c = low & 0x0f;
                let k = (low >> 4) & 0x0f;
                assert_eq!(bytes[off + 41], 0, "{name} batch {idx} reserved byte");
                assert_eq!(k, 3, "{name} batch {idx} must record k=K-1=3");
                assert!(c <= k, "{name} batch {idx} c={c} > k={k}");
                if idx == 0 || idx == 1 {
                    assert_eq!(
                        c, 0,
                        "{name} batch {idx} must have c=0 because batch 0 rolled alone"
                    );
                }
                let body_len =
                    u32::from_le_bytes(bytes[off + 32..off + 36].try_into().unwrap()) as usize;
                let pad =
                    u16::from_le_bytes(bytes[off + 42..off + 44].try_into().unwrap()) as usize;
                off += FRAME_HEADER + body_len + pad;
                expected_lsn += u64::from(count);
                total_inspected += count as usize;
                idx += 1;
            }
            assert_eq!(expected_lsn, end_lsn, "{name}: missed live batches");
        }
        assert_eq!(total_inspected, model.len());

        // Clean close + reopen also drains first batch after open alone.
        let mut reopened = open_k(&disk, seg_size, reuse, 4).unwrap();
        assert_eq!(replay_all(&mut reopened), model);
        reopened.begin_append(&recs(&[b"after-reopen"])).unwrap();
        assert!(matches!(
            reopened.begin_append(&recs(&[b"blocked"])),
            Err(LogError::Busy)
        ));
    }
}

#[test]
fn shared_error_cursor_hazard_loses_acknowledged_wal_batch_unless_per_slot() {
    for shared in [true, false] {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(505, clock.clone());
        disk.set_faults(clean_faults());
        disk.set_write_unit(4096);
        disk.set_shared_error_cursor(shared);

        let mut wal = open_k(&disk, 64 * 1024, 0, 2).unwrap();
        assert_eq!(append_sync(&mut wal, &clock, b"b0").unwrap(), Lsn(1));

        // Older batch 1 lands at t=10, syncs at t=200 (own sync ok).
        // Newer batch 2 lands at t=20, syncs at t=50 (sync fails, gambling both).
        disk.push_next_op_times(10, 200);
        disk.push_next_op_times(20, 50);
        wal.begin_append(&recs(&[b"b1"])).unwrap();
        disk.fail_next_syncs_in(DIR, 1);
        wal.begin_append(&recs(&[b"b2"])).unwrap();

        clock.advance(300);
        let r1 = wal.poll_append().unwrap();
        drop(wal);
        disk.crash();

        let reopened = open_k(&disk, 64 * 1024, 0, 1).unwrap();
        assert_eq!(reopened.last(), Lsn(1), "gambled b1 did not survive crash");
        if shared {
            assert_eq!(
                r1.unwrap(),
                Lsn(2),
                "shared error cursor falsely acknowledges lost batch"
            );
        } else {
            assert!(
                r1.is_err(),
                "per-slot error cursors report writeback failure instead of losing b1"
            );
        }
    }
}

#[test]
fn padding_bytes_per_command_matches_write_unit_formula() {
    for unit in [4096usize, 16_384] {
        for payload_len in [64usize, 256] {
            for count in [1usize, 8, 64, 512] {
                let clock = SimClock::new(0);
                let disk = SimDisk::new(600, clock.clone());
                disk.set_faults(clean_faults());
                disk.set_write_unit(unit);

                let mut wal = open_k(&disk, 512 * 1024, 0, 1).unwrap();
                let payload = vec![0x33u8; payload_len];
                let mut batch = Records::new();
                for _ in 0..count {
                    batch.push(&payload);
                }

                // First batch starts after SEG_HEADER (64 B); second batch is
                // the steady-state unit-aligned batch.
                for _ in 0..2 {
                    wal.begin_append(&batch).unwrap();
                    loop {
                        if let Some(res) = wal.poll_append() {
                            res.unwrap();
                            break;
                        }
                        clock.advance(50_000);
                    }
                }
                wal.close().unwrap();

                let seg = disk.read_file(DIR, "0000000001.seg").unwrap();
                let raw = FRAME_HEADER + count * (4 + payload_len);

                let seg0_pad =
                    u16::from_le_bytes(seg[SEG_HEADER + 42..SEG_HEADER + 44].try_into().unwrap())
                        as usize;
                let want_seg0_pad = (SEG_HEADER + raw).next_multiple_of(unit) - (SEG_HEADER + raw);
                assert_eq!(
                    seg0_pad, want_seg0_pad,
                    "seg0 unit={unit} payload={payload_len} n={count}"
                );

                let steady_off = SEG_HEADER + raw + seg0_pad;
                assert!(steady_off.is_multiple_of(unit));
                let steady_pad =
                    u16::from_le_bytes(seg[steady_off + 42..steady_off + 44].try_into().unwrap())
                        as usize;
                let want_steady_pad = raw.next_multiple_of(unit) - raw;
                assert_eq!(
                    steady_pad, want_steady_pad,
                    "steady unit={unit} payload={payload_len} n={count}"
                );
                let pad_per_cmd = steady_pad as f64 / count as f64;
                assert!(
                    pad_per_cmd < unit as f64 / count as f64,
                    "pad/cmd bounded strictly below unit/n"
                );
            }
        }
    }
}

struct FlipFlushOnSeg {
    inner: Arc<dyn Dir>,
    disk: Arc<SimDisk>,
    target: &'static str,
}

impl Dir for FlipFlushOnSeg {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        if name == self.target {
            self.disk.set_shared_full_flush(false);
        }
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

#[test]
fn roll_on_updates_stale_k_flag_when_concurrency_rises_across_roll() {
    let clock = SimClock::new(0);
    let disk = Arc::new(SimDisk::new(701, clock.clone()));
    disk.set_faults(Faults {
        flush_latency: (10_000, 10_000),
        ..clean_faults()
    });
    disk.set_write_unit(4096);

    let dir = disk.dir(DIR).writes_in_flight(4).unwrap();
    // Clamp segment 1's effective concurrency to 1 while encoding the roll.
    disk.set_shared_full_flush(true);
    let wrapped: Arc<dyn Dir> = Arc::new(FlipFlushOnSeg {
        inner: dir,
        disk: Arc::clone(&disk),
        target: "0000000002.seg",
    });

    // 16 KiB holds 4 aligned 4 KiB batches per segment.
    let seg_size = 16 * 1024;
    let mut wal = Wal::open_with_secret(
        wrapped,
        WalConfig {
            segment_size: seg_size,
            reuse_segments: 0,
            writes_in_flight: 4,
        },
        SECRET,
    )
    .unwrap();
    assert_eq!(wal.appends_in_flight(), 1);
    for i in 1..=4u8 {
        assert_eq!(
            append_sync(&mut wal, &clock, &[i; 64]).unwrap(),
            Lsn(i as u64)
        );
    }
    let seg1 = disk.read_file(DIR, "0000000001.seg").unwrap();
    assert_eq!(seg1[SEG_HEADER + 40], 0x00, "seg 1 encoded k=0");

    // Batch 5 rolls onto segment 2; opening segment 2 clears shared_full_flush
    // so new_k rises from 0 to 3 inside roll_on.
    assert_eq!(append_sync(&mut wal, &clock, &[5; 64]).unwrap(), Lsn(5));
    assert_eq!(wal.appends_in_flight(), 4);
    let seg2 = disk.read_file(DIR, "0000000002.seg").unwrap();
    assert_eq!(
        seg2[SEG_HEADER + 40],
        0x30,
        "seg 2 batch 0 must update k_flag to 3 (c=0) and re-seal"
    );

    // Overlap batch 6 and batch 7 on segment 2, then emulate a crash leaving
    // batch 6 with an unreadable torn header (half-written) and batch 7 with
    // non-zero torn noise past batch 6's unit.
    wal.begin_append(&recs(&[&[6; 64]])).unwrap();
    wal.begin_append(&recs(&[&[7; 64]])).unwrap();
    clock.advance(500_000);
    assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(6));
    assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(7));
    drop(wal);

    let mut f = disk.dir(DIR).open("0000000002.seg").unwrap();
    f.write_at(4096 + 20, &vec![0u8; 4096 - 20]).unwrap();
    f.write_at(8192, &[0x77u8; 128]).unwrap();
    f.write_at(8192 + 128, &vec![0u8; 4096 - 128]).unwrap();
    f.sync().unwrap();
    drop(f);

    let mut reopened = open_k(&disk, seg_size, 0, 1).unwrap();
    assert_eq!(reopened.last(), Lsn(5));
    assert_eq!(replay_all(&mut reopened).len(), 5);
}

#[test]
fn scan_copied_segment_checks_hole_is_damage_starting_at_offset() {
    for overlap in [false, true] {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(800 + u64::from(overlap), clock.clone());
        disk.set_faults(clean_faults());
        disk.set_write_unit(4096);

        let seg_size = 32 * 1024;
        let mut wal = open_k(&disk, seg_size, 4, 4).unwrap();
        // Fill segs 1 and 2, release them into pool, fill seg 3, roll into reused seg 4.
        for i in 0..17u32 {
            append_sync(&mut wal, &clock, &i.to_le_bytes()).unwrap();
        }
        wal.release_before(Lsn(17)).unwrap();
        // Fill seg 3 and pre-prepared fresh seg 4, rolling into reused seg 5 (Lsn 33).
        for i in 17..33u32 {
            append_sync(&mut wal, &clock, &i.to_le_bytes()).unwrap();
        }
        let seg_name = latest_seg_name(&disk);
        let seg_seq: u64 = seg_name.strip_suffix(".seg").unwrap().parse().unwrap();
        assert_eq!(disk.read_file(DIR, &seg_name).unwrap()[56], 1);

        if overlap {
            // b1 (c=0, Lsn 34) and b2 (c=1, Lsn 35) overlap in flight.
            wal.begin_append(&recs(&[b"b1"])).unwrap();
            wal.begin_append(&recs(&[b"b2"])).unwrap();
            clock.advance(500_000);
            assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(34));
            assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(35));
        } else {
            // Sequential: b2 has c=0, proving Lsn 34 was durable before b2 began.
            assert_eq!(append_sync(&mut wal, &clock, b"b1").unwrap(), Lsn(34));
            assert_eq!(append_sync(&mut wal, &clock, b"b2").unwrap(), Lsn(35));
        }
        wal.close().unwrap();

        // Place valid sealed b2 (Lsn 27) right at offset 4096 (where Lsn 26 goes)
        // and wipe everything past 8192 so nothing appears at offset + 1 or later.
        let raw = disk.read_file(DIR, &seg_name).unwrap();
        let b2_unit = raw[8192..12_288].to_vec();
        let mut copy = disk.dir(DIR).create("copy.seg").unwrap();
        copy.write_at(0, &raw).unwrap();
        copy.write_at(4096, &b2_unit).unwrap();
        copy.write_at(8192, &vec![0u8; seg_size as usize - 8192])
            .unwrap();
        copy.sync().unwrap();

        let res = scan_copied_segment(&mut *copy, seg_seq, None, Some(SECRET), true);
        if overlap {
            assert!(
                res.is_ok(),
                "in-flight c=1 batch at offset should trim cleanly: {res:?}"
            );
            let trimmed = disk.read_file(DIR, "copy.seg").unwrap();
            assert!(trimmed[4096..8192].iter().all(|&b| b == 0));
        } else {
            let err = res.expect_err("durable c=0 out-of-sequence batch at offset must fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }
}

#[test]
fn caller_floor_and_idle_mark_refuse_damage_to_acknowledged_overlapping_batches_without_wiping() {
    // 1. Caller floor (`Wal::open_at_least` and `Wal::open_deferring_at_least`)
    // refuses damage at rest below `floor` without wiping sealed batches past the hole.
    {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(4991, clock.clone());
        disk.set_faults(clean_faults());
        disk.set_write_unit(4096);

        let mut wal = open_k(&disk, 64 * 1024, 0, 4).unwrap();
        assert_eq!(append_sync(&mut wal, &clock, b"b0").unwrap(), Lsn(1));
        for j in 1..=4u64 {
            let body = format!("b{j}-body");
            wal.begin_append(&recs(&[body.as_bytes()])).unwrap();
        }
        clock.advance(500_000);
        for j in 2..=5u64 {
            assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(j));
        }
        drop(wal);

        // Corrupt acknowledged batch at Lsn(3) (offset 8192), while Lsn(4) and Lsn(5)
        // remain intact at 12288..20480.
        assert!(disk.corrupt(DIR, "0000000001.seg", 8192 + FRAME_HEADER as u64, 0xff));
        let before_tail = disk.read_file(DIR, "0000000001.seg").unwrap()[12288..20480].to_vec();

        let cfg = WalConfig {
            segment_size: 64 * 1024,
            reuse_segments: 0,
            writes_in_flight: 4,
        };
        let dir = disk.dir(DIR).writes_in_flight(4).unwrap();
        assert!(matches!(
            Wal::open_at_least(Arc::clone(&dir), cfg.clone(), SECRET, Lsn(5)),
            Err(LogError::Corrupt { lsn: Lsn(3), .. })
        ));
        assert!(matches!(
            Wal::open_deferring_at_least(Arc::clone(&dir), cfg.clone(), SECRET, Lsn(5)),
            Err(LogError::Corrupt { lsn: Lsn(3), .. })
        ));
        // Tail bytes at 12288..20480 were NOT wiped by the refused opens!
        let after_tail = disk.read_file(DIR, "0000000001.seg").unwrap()[12288..20480].to_vec();
        assert_eq!(after_tail, before_tail);

        // When the caller's floor is Lsn(2) (so Lsn(3)..=Lsn(5) were never acknowledged),
        // the open cuts the unacknowledged tail cleanly and reports OpenCut.
        let reopened = Wal::open_at_least(dir, cfg, SECRET, Lsn(2)).unwrap();
        assert_eq!(reopened.last(), Lsn(2));
        assert_eq!(
            reopened.cut_at_open(),
            Some(OpenCut::new(Lsn(3), 2, Lsn(4), Lsn(5)))
        );
    }

    // 2. Ping-pong asynchronous `idle` mark (`Wal::note_idle`) protects acknowledged
    // overlapping bursts across unclosed crashes, survives a torn second slot, passes
    // `verify_wal`, and is removed on clean `close()`.
    {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(4992, clock.clone());
        disk.set_faults(clean_faults());
        disk.set_write_unit(4096);

        let mut wal = open_k(&disk, 64 * 1024, 0, 4).unwrap();
        assert_eq!(append_sync(&mut wal, &clock, b"b0").unwrap(), Lsn(1));

        // Burst 1: Lsn(2)..=Lsn(3) overlap -> drain -> note_idle() writes slot 0 (0..4096).
        wal.begin_append(&recs(&[b"b1"])).unwrap();
        wal.begin_append(&recs(&[b"b2"])).unwrap();
        clock.advance(500_000);
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(2));
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(3));
        wal.note_idle();
        clock.advance(500_000);

        // Burst 2: Lsn(4)..=Lsn(5) overlap -> drain -> note_idle() writes slot 1 (4096..8192).
        wal.begin_append(&recs(&[b"b3"])).unwrap();
        wal.begin_append(&recs(&[b"b4"])).unwrap();
        clock.advance(500_000);
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(4));
        assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(5));
        wal.note_idle();
        clock.advance(500_000);
        drop(wal);
        disk.crash();

        assert!(disk.durable_names(DIR).contains(&"idle".to_string()));
        let report = zero_rs_wal::verify_wal(&*disk.dir(DIR)).unwrap();
        assert!(
            report.is_clean(),
            "verify_wal must accept durable idle mark: {report:?}"
        );

        // Tear slot 1 (4096..8192) as if a crash interrupted Burst 2's idle mark write:
        // slot 0 (0..4096, Lsn(3)) remains intact in its own write unit!
        assert!(disk.corrupt(DIR, "idle", 4096 + 10, 0xff));

        // Damage to Lsn(2) (below slot 0's floor Lsn(3)) is refused even with floor = 0!
        assert!(disk.corrupt(DIR, "0000000001.seg", 4096 + FRAME_HEADER as u64, 0xff));
        assert!(matches!(
            open_k(&disk, 64 * 1024, 0, 4),
            Err(LogError::Corrupt { lsn: Lsn(2), .. })
        ));
        // Undo Lsn(2) corruption so the log is whole at Lsn(5), reopen, and clean close:
        // `close()` removes `idle` and writes `closed`.
        assert!(disk.corrupt(DIR, "0000000001.seg", 4096 + FRAME_HEADER as u64, 0xff));
        let mut clean_wal = open_k(&disk, 64 * 1024, 0, 4).unwrap();
        assert_eq!(clean_wal.last(), Lsn(5));
        clean_wal.close().unwrap();
        assert!(!disk.durable_names(DIR).contains(&"idle".to_string()));
        assert!(disk.durable_names(DIR).contains(&"closed".to_string()));
        let closed_report = zero_rs_wal::verify_wal(&*disk.dir(DIR)).unwrap();
        assert!(closed_report.is_clean(), "{closed_report:?}");
    }
}
