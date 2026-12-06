//! Faults the simulator found in the crates it runs.
//!
//! Each test here says what should hold, in the smallest case in which it
//! once did not. Every one of them failed until the fault was fixed, and
//! the decision that fixed it is named with it. The tests stay, so that a
//! fault that comes back is seen. Nothing in the simulator steers around
//! them.

mod common;

use std::sync::Arc;

use common::*;
use zr_core::{Log, LogError, Records, Refusal};
use zr_engine::{Caller, Engine, EngineConfig};
use zr_io::{SimClock, SimDisk};
use zr_testkit::MemLog;
use zr_wal::{Wal, WalConfig};

/// Appends one batch and waits until it is durable.
fn append(wal: &mut Wal, clock: &SimClock, payloads: &[&[u8]]) -> Lsn {
    let mut records = Records::new();
    for payload in payloads {
        records.push(payload);
    }
    wal.begin_append(&records).expect("the append begins");
    loop {
        if let Some(result) = wal.poll_append() {
            return result.expect("the append succeeds");
        }
        clock.advance(50_000);
    }
}

/// The log: `torn_header` in `crates/wal/src/format.rs` took a batch
/// header that lies across a sector boundary, with nothing but zeros on one
/// side of it, for a write that a crash cut short. `Wal::open` in
/// `crates/wal/src/wal.rs` then treated it as the end of the log without
/// looking at what follows, and wiped the rest of the segment.
///
/// So one damaged byte in the middle of the log made every record after it
/// disappear without an error, although they had been acknowledged. Fixed
/// by D115.
#[test]
fn a_damaged_batch_header_in_the_middle_of_the_log_is_reported_and_not_cut_off() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(7, clock.clone());
    // A log written unpadded, as logs were before their batches were padded
    // to the write unit (D502), which is where the fault was found. Such a
    // log is still read.
    disk.set_write_unit(1);
    let dir = disk.dir("wal");
    let cfg = WalConfig {
        segment_size: 8192,
        ..WalConfig::default()
    };
    let mut wal = Wal::open(dir.clone(), cfg.clone()).expect("an empty log opens");

    // 64 bytes of segment header, 48 of batch header, 4 of record length and
    // 395 of record: the second batch starts at offset 511, the last byte of
    // a sector.
    append(&mut wal, &clock, &[&[7u8; 395]]);
    append(&mut wal, &clock, &[b"second"]);
    assert_eq!(append(&mut wal, &clock, &[b"third"]), Lsn(3));
    drop(wal);

    let segment = disk
        .read_file("wal", "0000000001.seg")
        .expect("the segment is there");
    assert_eq!(
        &segment[511..515],
        b"ZRB3",
        "the second batch starts at offset 511"
    );
    // The first byte of the second batch's header becomes zero.
    assert!(disk.corrupt("wal", "0000000001.seg", 511, b'Z'));

    match Wal::open(dir, cfg) {
        Err(LogError::Corrupt { .. }) => {}
        Err(other) => panic!("the damage was reported as something else: {other}"),
        Ok(wal) => panic!(
            "the log opened without an error and ends at position {}: records 2 and 3 were durable and are gone",
            wal.last()
        ),
    }
}

/// The simulated disk: the slot for a write in flight belonged to the file,
/// not to the handle that began it (`SimFile::begin_write_sync` in
/// `crates/io/src/sim.rs`), and nothing cleared it when that handle was
/// dropped. A handle opened afterwards was told `WouldBlock` for ever, on a
/// disk that had nothing wrong with it. Fixed by D117.
#[test]
fn a_write_left_in_flight_by_a_dropped_handle_does_not_block_the_next_handle() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(7, clock.clone());
    let dir = disk.dir("data");
    let mut first = dir.create("file").expect("the file is created");
    first
        .begin_write_sync(0, vec![1; 512])
        .expect("the first write begins");

    // The process goes away with the write in flight. The machine does not
    // crash, and a long time passes.
    drop(first);
    clock.advance(1_000_000_000);

    let mut second = dir.open("file").expect("the file opens again");
    let began = second.begin_write_sync(512, vec![2; 512]);
    assert!(
        began.is_ok(),
        "a new handle on a healthy disk could not write: {:?}",
        began.err()
    );
}

/// What the fault above did to a partition: a process that was restarted
/// while an append was in flight came back with a log that failed its first
/// append, so the engine stopped and refused everything. Seed 11.
#[test]
fn a_restart_in_the_middle_of_an_append_leaves_an_engine_that_works() {
    let mut world = world(SimConfig {
        seed: 11,
        ..SimConfig::default()
    });
    world.command(b"alice", None, Command::Deposit(5));
    world.advance(1);
    assert!(
        world.engine().assigned() > world.engine().durable(),
        "the append is in flight"
    );

    restart(&mut world);
    let token = world.command(b"alice", None, Command::Deposit(7));
    let outcomes = world.settle();
    match answer(&world, &outcomes, token) {
        Outcome::Accepted { .. } => {}
        other => fail(
            &world,
            format!(
                "after a restart without a crash, on a healthy disk, the command was answered {other:?}"
            ),
        ),
    }
}

/// The tokens of the subscribers of sixteen keys, in the order an engine
/// that stops tells them.
fn order_of_notices() -> Vec<u64> {
    let mut engine: Engine<Ledger, u64> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(MemLog::new()),
        None,
        EngineConfig::default(),
    )
    .expect("the engine opens");
    for token in 0..16u64 {
        engine.subscribe(token, format!("key-{token}").as_bytes());
    }
    while engine.next_outcome().is_some() {}
    engine.halt("stopped by the test");
    let mut order = Vec::new();
    while let Some((token, outcome)) = engine.next_outcome() {
        if matches!(outcome, Outcome::Ended { .. }) {
            order.push(token);
        }
    }
    assert_eq!(order.len(), 16, "every subscriber is told once");
    order
}

/// The engine: `Subs::drain` in `crates/engine/src/subs.rs` walked a
/// `HashMap`, so the order in which the subscribers of different keys were
/// told that the partition stopped (`Engine::stop` and
/// `Engine::end_subscriptions` in `crates/engine/src/engine.rs`) changed
/// from one run to the next. The same inputs did not give the same outputs.
/// Fixed by D116.
#[test]
fn subscribers_are_told_of_a_stop_in_the_same_order_every_time() {
    let first = order_of_notices();
    for run in 1..8 {
        assert_eq!(
            order_of_notices(),
            first,
            "run {run} told the same subscribers in another order"
        );
    }
}

/// What the fault above did to the simulator: two worlds with the same
/// seed and the same calls did not give the same transcript. Seed 12.
#[test]
fn the_same_seed_gives_the_same_transcript_when_subscribers_of_several_keys_are_told_of_a_stop() {
    let transcript = || {
        let mut world = world(SimConfig {
            seed: 12,
            ..SimConfig::default()
        });
        for key in ACCOUNTS {
            world.subscribe(key);
        }
        world.settle();
        world.fail_next_syncs(1);
        world.command(b"alice", None, Command::Deposit(5));
        world.settle();
        assert!(world.engine().is_stopped());
        world.transcript().to_vec()
    };
    let first = transcript();
    for run in 1..8 {
        let again = transcript();
        let differs = first.iter().zip(&again).position(|(a, b)| a != b);
        if let Some(line) = differs {
            panic!(
                "seed 12, run {run}: the transcripts differ at line {line}:\n  {}\n  {}",
                first[line], again[line]
            );
        }
        assert_eq!(first.len(), again.len());
    }
}

/// The engine: when it stops, `Engine::stop` in `crates/engine/src/engine.rs`
/// rewrites every held outcome that waits on records that are not durable.
/// A notice that a subscription has ended (`Outcome::Ended`, queued by
/// `Engine::end_subscriptions`) had no arm of its own there, fell into the
/// one for answers, and became `Outcome::Refused`.
///
/// So a subscriber that asked nothing was sent an answer, and was never
/// told that its subscription ended. Fixed by D116.
#[test]
fn a_notice_that_a_subscription_ended_stays_a_notice_when_the_engine_stops() {
    let mut engine: Engine<Ledger, u64> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(MemLog::new()),
        None,
        EngineConfig::default(),
    )
    .expect("the engine opens");
    engine.subscribe(1, b"alice");
    assert!(matches!(
        engine.next_outcome(),
        Some((1, Outcome::Subscribed { .. }))
    ));

    // A record that is not durable yet: what is produced now waits for it.
    engine.command(2, &Caller::key(b"bob"), None, Command::Deposit(5));
    engine.end_subscriptions(Refusal::new(RefusalCode::ShuttingDown, "shutting down"));
    engine.halt("stopped by the test");

    let mut for_subscriber = Vec::new();
    while let Some((token, outcome)) = engine.next_outcome() {
        if token == 1 {
            for_subscriber.push(outcome);
        }
    }
    assert!(
        matches!(&for_subscriber[..], [Outcome::Ended { .. }]),
        "the subscriber, which had no request waiting, was sent {for_subscriber:?}"
    );
}

/// A log of three batches in one segment. The first batch ends where a
/// sector does, the second covers the sector after it and some of the next.
/// The log is written unpadded, as logs were before their batches were
/// padded to the write unit (D502), which is where the faults below were
/// found. Such a log is still read.
fn three_batches(disk: &SimDisk, clock: &SimClock) -> WalConfig {
    disk.set_write_unit(1);
    let cfg = WalConfig {
        segment_size: 8192,
        ..WalConfig::default()
    };
    let mut wal = Wal::open(disk.dir("wal"), cfg.clone()).expect("an empty log opens");
    // 64 bytes of segment header, 48 of batch header, 4 of record length and
    // 396 of record: the second batch starts at offset 512.
    append(&mut wal, clock, &[&[7u8; 396]]);
    append(&mut wal, clock, &[&[8u8; 584]]);
    assert_eq!(append(&mut wal, clock, &[b"third"]), Lsn(3));
    drop(wal);
    let segment = disk
        .read_file("wal", "0000000001.seg")
        .expect("the segment is there");
    assert_eq!(
        &segment[512..516],
        b"ZRB3",
        "the second batch starts at offset 512"
    );
    assert_eq!(
        &segment[1148..1152],
        b"ZRB3",
        "the third batch starts at offset 1148"
    );
    cfg
}

/// Makes one sector of a file read back as zeros.
fn wipe_sector(disk: &SimDisk, name: &str, sector: u64) {
    let bytes = disk.read_file("wal", name).expect("the file is there");
    for at in sector * 512..(sector + 1) * 512 {
        disk.corrupt("wal", name, at, bytes[at as usize]);
    }
    let bytes = disk.read_file("wal", name).expect("the file is there");
    assert!(
        bytes[(sector * 512) as usize..((sector + 1) * 512) as usize]
            .iter()
            .all(|byte| *byte == 0)
    );
}

/// The log: `Wal::open` in `crates/wal/src/wal.rs` took 32 zero bytes
/// where a batch header would be for the end of the data (`Scan::End`) and
/// did not look at what follows, the way it did for a header that fails
/// its checks. `settle_tail` then wiped the rest of the segment.
///
/// So when the sector that holds a batch header in the middle of the last
/// segment read back as zeros, the log opened without an error and every
/// record from that batch on was gone, although the batches after the
/// sector were whole, continued the log and had been acknowledged. A crash
/// cannot leave that picture: nothing is written after the last write.
/// Fixed by D132.
#[test]
fn a_wiped_sector_in_the_middle_of_the_log_is_reported_and_not_taken_for_its_end() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(7, clock.clone());
    let cfg = three_batches(&disk, &clock);

    // The sector with the header of the second batch and the start of its
    // body. The first batch and the third are untouched.
    wipe_sector(&disk, "0000000001.seg", 1);

    match Wal::open(disk.dir("wal"), cfg) {
        Err(LogError::Corrupt { .. }) => {}
        Err(other) => panic!("the damage was reported as something else: {other}"),
        Ok(wal) => panic!(
            "the log opened without an error and ends at position {}: records 2 and 3 were durable and are gone",
            wal.last()
        ),
    }
}

/// The log: `Wal::open` in `crates/wal/src/wal.rs` took a segment file
/// whose first 64 bytes are zero for one that was prepared and never
/// written, without looking at the rest of the file, and removed it.
///
/// So when the first sector of the last segment read back as zeros, the
/// log opened without an error and every record of that segment was gone,
/// although whole batches that had been acknowledged followed in the file.
/// A first write that a crash cut short cannot leave that picture: it holds
/// one batch, and that batch's header is in the first sector too. Fixed by
/// D132.
#[test]
fn a_wiped_first_sector_of_the_last_segment_is_reported_and_the_segment_is_not_removed() {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(7, clock.clone());
    let cfg = three_batches(&disk, &clock);

    // The sector with the segment's header and the whole first batch. The
    // second and third batches are untouched.
    wipe_sector(&disk, "0000000001.seg", 0);

    match Wal::open(disk.dir("wal"), cfg) {
        Err(LogError::Corrupt { .. }) => {}
        Err(other) => panic!("the damage was reported as something else: {other}"),
        Ok(wal) => panic!(
            "the log opened without an error and ends at position {}: records 1 to 3 were durable and are gone",
            wal.last()
        ),
    }
}

/// A log with one durable record, and after it the first part of a batch
/// whose write failed part of the way through. Returns how many bytes of
/// that batch are in the file.
fn a_failed_write_after_one_record(disk: &SimDisk, clock: &SimClock, cfg: &WalConfig) -> usize {
    let mut wal = Wal::open(disk.dir("wal"), cfg.clone()).expect("an empty log opens");
    // 64 bytes of segment header, 48 of batch header, 4 of record length and
    // 5 of record: the next batch goes to offset 121.
    assert_eq!(append(&mut wal, clock, &[b"first"]), Lsn(1));

    // What the failed write did put down stays on the disk.
    disk.set_faults(Faults {
        crash_keep: (1, 1),
        ..Faults::default()
    });
    disk.fail_next_writes(1);
    let mut records = Records::new();
    records.push(&[9u8; 3000]);
    wal.begin_append(&records).expect("the append begins");
    let failed = loop {
        if let Some(result) = wal.poll_append() {
            break result;
        }
        clock.advance(50_000);
    };
    assert!(failed.is_err(), "the write was made to fail");
    drop(wal);
    let segment = disk
        .read_file("wal", "0000000001.seg")
        .expect("the segment is there");
    segment[121..]
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |last| last + 1)
}

/// The log: `settle_tail` in `crates/wal/src/wal.rs` wiped what follows
/// the last whole batch only where reading the file showed something other
/// than zeros. When the sync at the end of it failed, the open failed, and
/// the zeros it had written were in the cache and not always on the disk.
/// The next open read zeros there, wrote nothing, and its sync covered
/// nothing: what the unfinished batch left behind was still on the disk,
/// and the log took it for gone.
///
/// Batches appended after that covered the start of it. After a crash the
/// rest of it followed the last whole batch, was not a batch header, and
/// `Wal::open` reported damage. The log did not open again, although every
/// record that was acknowledged was there and whole. The soak found it, at
/// seed 9603 with 600 steps. Fixed by D133.
#[test]
fn a_wipe_whose_sync_failed_is_made_again_before_the_log_goes_on() {
    let cfg = WalConfig {
        segment_size: 8192,
        ..WalConfig::default()
    };
    // The disk decides how much of a failed write lands. A seed is taken
    // on which it is enough to reach past the batch written later.
    let (disk, clock) = (1..64)
        .find_map(|seed| {
            let clock = SimClock::new(0);
            let disk = SimDisk::new(seed, clock.clone());
            (a_failed_write_after_one_record(&disk, &clock, &cfg) >= 1024).then_some((disk, clock))
        })
        .expect("on some seed a failed write leaves two sectors of its batch behind");

    // The log is opened. It cuts the unfinished batch off and writes zeros
    // over it, the sync of that fails, and what was written does not reach
    // the disk.
    disk.set_faults(Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    });
    disk.fail_next_syncs(1);
    assert!(
        matches!(
            Wal::open(disk.dir("wal"), cfg.clone()),
            Err(LogError::Io(_))
        ),
        "the open with a failing sync fails"
    );

    // The process starts again on a disk that works, and the log goes on.
    let mut wal = Wal::open(disk.dir("wal"), cfg.clone()).expect("the log opens");
    assert_eq!(wal.last(), Lsn(1));
    assert_eq!(append(&mut wal, &clock, &[b"second"]), Lsn(2));
    drop(wal);

    // The machine crashes. Both records were durable.
    disk.crash();
    match Wal::open(disk.dir("wal"), cfg) {
        Ok(wal) => assert_eq!(wal.last(), Lsn(2), "both records are in the log"),
        Err(e) => panic!(
            "after a crash the log does not open again, with records 1 and 2 whole on the disk: {e}"
        ),
    }
}
