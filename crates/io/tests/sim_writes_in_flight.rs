//! Tests for the simulated disk's multiple write-and-syncs in flight model:
//! bounds and shared-flush refusal, out-of-order completions with ordered
//! reporting, per-operation sync coverage, per-description writeback error
//! cursors vs. the shared-cursor hazard switch, failed middle writes, and
//! shared-write-unit detection.

#![forbid(unsafe_code)]

use std::io;

use zero_rs_io::{Clock, Faults, MAX_WRITES_IN_FLIGHT, SimClock, SimDisk};

fn clean_faults() -> Faults {
    Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        crash_scramble: (0, 1),
        ..Faults::default()
    }
}

#[test]
fn bounds_shared_flush_refusal_and_subdir_inheritance() {
    let disk = SimDisk::new(1, SimClock::new(0));
    let root = disk.dir("root");
    assert_eq!(root.create("one").unwrap().writes_in_flight(), 1);

    for bad in [0, MAX_WRITES_IN_FLIGHT + 1] {
        let err = root.writes_in_flight(bad).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("writes_in_flight"),
            "unexpected error: {err}"
        );
    }

    let four = root.writes_in_flight(4).unwrap();
    assert_eq!(four.create("a").unwrap().writes_in_flight(), 4);
    let sub = four.subdir("sub").unwrap();
    assert_eq!(sub.create("b").unwrap().writes_in_flight(), 4);
    let opened = four.open_subdir("sub").unwrap().unwrap();
    assert_eq!(opened.open("b").unwrap().writes_in_flight(), 4);

    // A disk that shares full flushes (macOS model) caps every file at 1.
    let shared_disk = SimDisk::new(2, SimClock::new(0));
    shared_disk.set_shared_full_flush(true);
    let sroot = shared_disk.dir("root");
    assert!(sroot.writes_in_flight(1).is_ok());
    let err = sroot.writes_in_flight(2).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);

    // Toggling shared full flushes after opening also clamps live handles to 1.
    disk.set_shared_full_flush(true);
    assert_eq!(four.open("a").unwrap().writes_in_flight(), 1);
}

#[test]
fn out_of_order_completions_report_in_begin_order_and_hold_slots_until_polled() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(7, clock.clone());
    let dir = disk.dir("log").writes_in_flight(4).unwrap();
    let mut f = dir.create("seg").unwrap();
    f.set_len(16 * 4096).unwrap();
    f.sync().unwrap();

    // Script batch 0 slowest (100), batches 1..=3 faster (40, 20, 60).
    for (wd, sd) in [(10, 100), (10, 40), (10, 20), (10, 60)] {
        disk.push_next_op_times(wd, sd);
    }
    for i in 0..4u8 {
        f.begin_write_sync(u64::from(i) * 4096, vec![i + 1; 4096])
            .unwrap();
    }
    assert_eq!(disk.stats_in("log").most_writes_in_flight, 4);
    assert_eq!(disk.stats_in("log").shared_unit_writes, 0);

    // Advance to 80: batches 1, 2, 3 all finish while batch 0 is still running.
    // Slots remain occupied until batch 0 is polled in begin order.
    clock.advance(80);
    assert!(f.poll_write_sync().is_none());
    let busy = f.begin_write_sync(4 * 4096, vec![9; 4096]).unwrap_err();
    assert_eq!(busy.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(disk.stats_in("log").out_of_order_completions, 3);

    // At t = 100 batch 0 finishes; all four report strictly in begin order.
    clock.advance(20);
    for i in 0..4u8 {
        let (buf, res) = f.poll_write_sync().expect("expected completed write");
        res.unwrap();
        assert_eq!(buf[0], i + 1);
    }
    assert!(f.poll_write_sync().is_none());

    // Randomized seeds also produce natural out-of-order completions.
    let rclock = SimClock::new(0);
    let rdisk = SimDisk::new(42, rclock.clone());
    let rdir = rdisk.dir("log").writes_in_flight(4).unwrap();
    let mut rf = rdir.create("seg").unwrap();
    for round in 0..20u64 {
        for slot in 0..4u64 {
            let tag = (round * 4 + slot) as u8;
            rf.begin_write_sync((round * 4 + slot) * 4096, vec![tag; 4096])
                .unwrap();
        }
        rclock.advance(500_000);
        for slot in 0..4u64 {
            let tag = (round * 4 + slot) as u8;
            let (buf, res) = rf.poll_write_sync().unwrap();
            res.unwrap();
            assert_eq!(buf[0], tag);
        }
    }
    assert!(rdisk.stats_in("log").out_of_order_completions > 0);
    assert_eq!(rdisk.stats_in("log").most_writes_in_flight, 4);
    assert_eq!(rdisk.stats_in("log").shared_unit_writes, 0);
}

#[test]
fn sync_covers_only_writes_landed_before_it_and_synchronous_writes_at_call_time() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(11, clock.clone());
    disk.set_faults(clean_faults());
    let dir = disk.dir("log").writes_in_flight(2).unwrap();
    let mut f = dir.create("seg").unwrap();
    f.set_len(3 * 4096).unwrap();
    f.sync().unwrap();
    dir.sync().unwrap();

    // Op 1 lands at 10 and syncs at 50; op 2 lands at 30 and syncs at 100.
    disk.push_next_op_times(10, 50);
    disk.push_next_op_times(30, 100);
    f.begin_write_sync(0, vec![0x11; 4096]).unwrap();
    f.begin_write_sync(4096, vec![0x22; 4096]).unwrap();

    // Synchronous write at t = 20 lands after op 1 (10) and before op 2 (30).
    clock.advance(20);
    f.write_at(2 * 4096, &[0x33; 4096]).unwrap();

    // At t = 50 op 1 completes; op 2 and the t = 20 sync write must NOT be durable yet.
    clock.advance(30);
    let (_, res) = f.poll_write_sync().unwrap();
    res.unwrap();
    assert!(f.poll_write_sync().is_none());

    drop(f);
    disk.crash();
    let bytes = disk.read_file("log", "seg").unwrap();
    assert!(bytes[..4096].iter().all(|&b| b == 0x11), "op 1 durable");
    assert!(
        bytes[4096..8192].iter().all(|&b| b == 0),
        "op 2 landed after op 1's sync started"
    );
    assert!(
        bytes[8192..12288].iter().all(|&b| b == 0),
        "sync write at t=20 landed after op 1's write_at=10"
    );
}

#[test]
fn per_slot_error_cursor_prevents_lost_write_exposed_by_shared_cursor_switch() {
    for shared in [true, false] {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(19, clock.clone());
        disk.set_faults(clean_faults());
        disk.set_shared_error_cursor(shared);
        let dir = disk.dir("log").writes_in_flight(2).unwrap();
        let mut f = dir.create("seg").unwrap();
        f.set_len(2 * 4096).unwrap();
        f.sync().unwrap();
        dir.sync().unwrap();

        // Op 1 writes at 10, syncs at 100 (own sync ok).
        // Op 2 writes at 20, syncs at 50 (own sync fails, gambling both op 1 and op 2).
        disk.push_next_op_times(10, 100);
        disk.push_next_op_times(20, 50);
        f.begin_write_sync(0, vec![0xaa; 4096]).unwrap();
        disk.fail_next_syncs_in("log", 1);
        f.begin_write_sync(4096, vec![0xbb; 4096]).unwrap();

        clock.advance(100);
        let (_, r1) = f.poll_write_sync().unwrap();
        let (_, r2) = f.poll_write_sync().unwrap();
        assert!(r2.is_err(), "shared={shared}: op 2 sync failed");

        drop(f);
        disk.crash();
        let bytes = disk.read_file("log", "seg").unwrap();
        let op1_on_disk = bytes[..4096].iter().all(|&b| b == 0xaa);
        assert!(!op1_on_disk, "clean_faults drops gambled write");

        if shared {
            assert!(
                r1.is_ok(),
                "shared error cursor must demonstrate op 2 stealing op 1's writeback error"
            );
        } else {
            assert!(
                r1.is_err(),
                "distinct error cursor per slot must report the writeback error to op 1"
            );
        }
    }
}

#[test]
fn failed_middle_write_leaves_later_write_ok_and_failed_sync_gambles_only_covered() {
    // Part 1: write-half failure on op 1 leaves op 2 Ok and durable.
    {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(23, clock.clone());
        disk.set_faults(clean_faults());
        let dir = disk.dir("log").writes_in_flight(2).unwrap();
        let mut f = dir.create("seg").unwrap();
        f.set_len(2 * 4096).unwrap();
        f.sync().unwrap();
        dir.sync().unwrap();

        disk.push_next_op_times(10, 30);
        disk.push_next_op_times(20, 60);
        disk.fail_next_writes_in("log", 1);
        f.begin_write_sync(0, vec![0x44; 4096]).unwrap();
        f.begin_write_sync(4096, vec![0x55; 4096]).unwrap();

        clock.advance(60);
        let (_, r1) = f.poll_write_sync().unwrap();
        let (_, r2) = f.poll_write_sync().unwrap();
        assert!(r1.is_err(), "op 1 write failed");
        assert!(r2.is_ok(), "op 2 write and sync succeeded independently");

        drop(f);
        disk.crash();
        let bytes = disk.read_file("log", "seg").unwrap();
        assert!(bytes[4096..8192].iter().all(|&b| b == 0x55));
    }

    // Part 2: sync failure on op 1 (write_at = 10) does not gamble op 2 (write_at = 30).
    {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(24, clock.clone());
        disk.set_faults(clean_faults());
        let dir = disk.dir("log").writes_in_flight(2).unwrap();
        let mut f = dir.create("seg").unwrap();
        f.set_len(2 * 4096).unwrap();
        f.sync().unwrap();
        dir.sync().unwrap();

        disk.push_next_op_times(10, 20);
        disk.push_next_op_times(30, 60);
        disk.fail_next_syncs_in("log", 1);
        f.begin_write_sync(0, vec![0x66; 4096]).unwrap();
        f.begin_write_sync(4096, vec![0x77; 4096]).unwrap();

        clock.advance(60);
        let (_, r1) = f.poll_write_sync().unwrap();
        let (_, r2) = f.poll_write_sync().unwrap();
        assert!(r1.is_err());
        // Slot 1 also observes the file's writeback error cursor (safe halt),
        // while op 2's own bytes still reached durable storage when op 2 synced.
        assert!(r2.is_err());

        drop(f);
        disk.crash();
        let bytes = disk.read_file("log", "seg").unwrap();
        assert!(bytes[..4096].iter().all(|&b| b == 0));
        assert!(bytes[4096..8192].iter().all(|&b| b == 0x77));
    }
}

#[test]
fn shared_unit_writes_counts_overlapping_write_units() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(31, clock.clone());
    let dir = disk.dir("log").writes_in_flight(2).unwrap();
    let mut f = dir.create("seg").unwrap();
    f.set_len(2 * 4096).unwrap();
    f.sync().unwrap();

    // Two unpadded writes inside unit 0 count as 1 shared-unit write.
    f.begin_write_sync(0, vec![1; 100]).unwrap();
    f.begin_write_sync(100, vec![2; 100]).unwrap();
    assert_eq!(disk.stats_in("log").shared_unit_writes, 1);

    clock.advance(500_000);
    f.poll_write_sync().unwrap().1.unwrap();
    f.poll_write_sync().unwrap().1.unwrap();

    // Two writes in distinct 4 KiB units do not increment the counter.
    f.begin_write_sync(0, vec![3; 4096]).unwrap();
    f.begin_write_sync(4096, vec![4; 4096]).unwrap();
    assert_eq!(disk.stats_in("log").shared_unit_writes, 1);
}

#[test]
fn drop_settles_due_multi_slot_ops_and_k1_matches_default_dir() {
    // Drop settles due op 1 while abandoning unsettled op 2.
    {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(41, clock.clone());
        disk.set_faults(clean_faults());
        let dir = disk.dir("log").writes_in_flight(2).unwrap();
        let mut f = dir.create("seg").unwrap();
        f.set_len(2 * 4096).unwrap();
        f.sync().unwrap();
        dir.sync().unwrap();
        disk.push_next_op_times(10, 40);
        disk.push_next_op_times(20, 100);
        f.begin_write_sync(0, vec![0x91; 4096]).unwrap();
        f.begin_write_sync(4096, vec![0x92; 4096]).unwrap();
        clock.advance(50);
        drop(f);
        disk.crash();
        let bytes = disk.read_file("log", "seg").unwrap();
        assert!(bytes[..4096].iter().all(|&b| b == 0x91));
        assert!(bytes[4096..8192].iter().all(|&b| b == 0));
    }

    // `dir.writes_in_flight(1)` performs the exact same RNG draws as default `dir`.
    let run = |explicit: bool| {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(777, clock.clone());
        let dir = if explicit {
            disk.dir("log").writes_in_flight(1).unwrap()
        } else {
            disk.dir("log")
        };
        let mut f = dir.create("seg").unwrap();
        for i in 0..25u64 {
            f.begin_write_sync(i * 4096, vec![i as u8; 4096]).unwrap();
            while f.poll_write_sync().is_none() {
                clock.advance(10_000);
            }
        }
        (clock.now(), disk.stats())
    };
    assert_eq!(run(false), run(true));
}
