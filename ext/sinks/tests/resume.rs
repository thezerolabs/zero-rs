//! Delivery that goes on where it stopped.
//!
//! The follower here does what the engine's does: it asks a sink once where
//! it had got to, delivers what comes after that in batches, and delivers a
//! batch again when it failed. Whatever happens on the way, a sink ends up
//! with every record of every partition once and in order.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use common::{Rec, append, of_partition};
use zero_rs_sinks::{JsonlConfig, JsonlSink, MemorySink, Record};
use zr_base::Rng;
use zr_core::{Lsn, PartitionId, Sink, SinkError};

fn dir(test: &str) -> PathBuf {
    common::fresh_dir("resume", test)
}

/// Opens a sink that begins its next file once one has reached `limit`
/// bytes.
fn open(dir: &Path, limit: u64) -> JsonlSink {
    let mut config = JsonlConfig::new(dir);
    config.max_file_bytes = limit;
    JsonlSink::open(config).unwrap()
}

/// Opens a sink as [`open`] does that also accepts gaps in the positions of
/// a partition.
fn open_accepting_gaps(dir: &Path, limit: u64) -> JsonlSink {
    let mut config = JsonlConfig::new(dir);
    config.max_file_bytes = limit;
    config.accept_gaps = true;
    JsonlSink::open(config).unwrap()
}

fn file(dir: &Path, number: u64) -> PathBuf {
    JsonlConfig::new(dir).file_path(number)
}

/// The log of one partition: records at positions 1, 2, 3 and so on, with
/// keys and facts of every kind a sink has to write.
fn log(partition: PartitionId, len: u64, rng: &mut Rng) -> Vec<Rec> {
    (1..=len)
        .map(|lsn| match rng.below(6) {
            // A record with no facts still moves the position.
            0 => Rec::new(partition, lsn, b"", &[]),
            1 => {
                let mut raw = vec![0u8; rng.below(60) as usize];
                rng.fill(&mut raw);
                Rec::new(partition, lsn, &raw[..raw.len().min(8)], &[&raw])
            }
            2 => Rec::new(
                partition,
                lsn,
                "caf\u{e9} \"quoted\" \\ \u{2028}".as_bytes(),
                &[b"{\"amount\":5}", b"", b"tenant\x1Fkey"],
            ),
            _ => Rec::plain(partition, lsn),
        })
        .collect()
}

/// Follows one partition's log into a sink.
struct Follower {
    partition: PartitionId,
    /// The position delivered up to, once the sink has been asked.
    at: Option<u64>,
    /// The most records in one batch.
    batch: usize,
}

impl Follower {
    fn new(partition: PartitionId, batch: usize) -> Follower {
        Follower {
            partition,
            at: None,
            batch,
        }
    }

    /// Delivers the next batch of the log, and says whether there was one.
    /// A failure leaves the follower where it was, so that its next step
    /// delivers the same records again.
    fn step<S: Sink + ?Sized>(&mut self, sink: &mut S, log: &[Rec]) -> Result<bool, SinkError> {
        let at = match self.at {
            Some(at) => at,
            None => {
                let at = sink.position(self.partition)?.0;
                self.at = Some(at);
                at
            }
        };
        let rest = &log[at as usize..];
        if rest.is_empty() {
            return Ok(false);
        }
        let batch = &rest[..rest.len().min(self.batch)];
        common::deliver(sink, batch)?;
        self.at = Some(batch[batch.len() - 1].lsn);
        Ok(true)
    }

    fn done(&self, log: &[Rec]) -> bool {
        self.at == Some(log.len() as u64)
    }
}

/// The records a memory sink kept for one partition, in the order it kept
/// them.
fn kept(records: &[Record], partition: PartitionId) -> Vec<Rec> {
    records
        .iter()
        .filter(|record| record.partition == partition)
        .map(|record| Rec {
            partition: record.partition,
            lsn: record.lsn.0,
            at: record.at.0,
            key: record.key.clone(),
            facts: record.facts.clone(),
        })
        .collect()
}

/// Checks that the files hold every partition's whole log, each record
/// once and in order, and nothing else.
fn check_exact(dir: &Path, logs: &[Vec<Rec>]) {
    let records = common::read_sink(dir, "facts");
    for (partition, log) in logs.iter().enumerate() {
        assert_eq!(
            of_partition(&records, partition as PartitionId),
            *log,
            "partition {partition}"
        );
    }
    assert_eq!(records.len(), logs.iter().map(Vec::len).sum::<usize>());
}

#[test]
fn a_memory_sink_that_fails_now_and_then_gets_every_record_once() {
    let mut rng = Rng::new(0xFA11);
    let logs: Vec<Vec<Rec>> = (0..3)
        .map(|partition| log(partition, 200, &mut rng))
        .collect();
    let mut sink = MemorySink::new();
    let seen = sink.handle();
    let mut followers: Vec<Follower> = (0..3)
        .map(|partition| Follower::new(partition, 7))
        .collect();
    let (mut failed, mut restarts, mut steps) = (0u64, 0, 0);
    while !followers
        .iter()
        .zip(&logs)
        .all(|(follower, log)| follower.done(log))
    {
        steps += 1;
        assert!(steps < 10_000);
        if rng.chance(1, 5) {
            seen.fail_next(rng.range(1, 3));
        }
        let partition = rng.below(3) as usize;
        if rng.chance(1, 10) {
            // The process starts again: a new follower, which knows only
            // what the sink tells it, and a clone standing in for the sink.
            followers[partition] = Follower::new(partition as PartitionId, 7);
            sink = sink.clone();
            restarts += 1;
        }
        if let Err(error) = followers[partition].step(&mut sink, &logs[partition]) {
            assert!(error.0.contains("told to fail"), "{error}");
            failed += 1;
        }
    }
    assert!(failed > 10, "{failed}");
    assert!(restarts > 5, "{restarts}");
    assert_eq!(seen.failures(), failed);
    // A failed delivery kept nothing, so nothing came a second time.
    assert_eq!(seen.repeats(), 0);
    let records = seen.records();
    assert_eq!(records.len(), 600);
    for (partition, log) in logs.iter().enumerate() {
        assert_eq!(kept(&records, partition as PartitionId), *log);
        assert_eq!(seen.position(partition as PartitionId), Lsn(200));
    }
}

#[test]
fn a_file_sink_goes_on_after_each_restart() {
    let dir = dir("restarts");
    let mut rng = Rng::new(0x60E5);
    let logs: Vec<Vec<Rec>> = (0..2)
        .map(|partition| log(partition, 60, &mut rng))
        .collect();
    let mut sessions = 0;
    loop {
        sessions += 1;
        assert!(sessions < 200);
        let mut sink = open(&dir, 2_000);
        let mut followers = [Follower::new(0, 5), Follower::new(1, 9)];
        // A few batches, and then the process stops.
        for _ in 0..rng.range(1, 4) {
            let partition = rng.below(2) as usize;
            followers[partition]
                .step(&mut sink, &logs[partition])
                .unwrap();
        }
        // A follower starts where the sink says, so nothing came twice.
        assert_eq!(sink.repeats(), 0);
        if (0..2).all(|partition| sink.position(partition).unwrap() == Lsn(60)) {
            break;
        }
    }
    assert!(sessions > 5, "{sessions}");
    assert!(common::numbered(&dir, "facts").len() > 3);
    check_exact(&dir, &logs);
}

#[test]
fn a_file_sink_that_fails_is_given_the_batch_again_and_keeps_it_once() {
    let dir = dir("failures");
    let mut rng = Rng::new(0x0B57);
    let logs = vec![log(0, 30, &mut rng), log(1, 30, &mut rng)];
    let mut sink = open(&dir, 700);
    let mut followers = [Follower::new(0, 4), Follower::new(1, 6)];
    let (mut failed, mut steps) = (0, 0);
    // A directory under the name of the next file makes the delivery that
    // needs that file fail, for as long as it is there.
    let mut blocked: Option<PathBuf> = None;
    while !followers
        .iter()
        .zip(&logs)
        .all(|(follower, log)| follower.done(log))
    {
        steps += 1;
        assert!(steps < 2_000);
        match &blocked {
            None if rng.chance(1, 3) => {
                let next = file(&dir, sink.file_number() + 1);
                fs::create_dir(&next).unwrap();
                blocked = Some(next);
            }
            Some(next) if rng.chance(1, 2) => {
                fs::remove_dir(next).unwrap();
                blocked = None;
            }
            _ => {}
        }
        let partition = rng.below(2) as usize;
        let before = followers[partition].at;
        match followers[partition].step(&mut sink, &logs[partition]) {
            Ok(_) => {}
            Err(_) => {
                assert!(blocked.is_some());
                assert_eq!(followers[partition].at, before);
                failed += 1;
            }
        }
    }
    assert!(failed > 3, "{failed}");
    if let Some(next) = blocked {
        fs::remove_dir(next).unwrap();
    }
    assert_eq!(sink.position(0).unwrap(), Lsn(30));
    assert_eq!(sink.position(1).unwrap(), Lsn(30));
    // Nothing of a failed batch was kept, so no record came twice.
    assert_eq!(sink.repeats(), 0);
    drop(sink);
    check_exact(&dir, &logs);
}

#[test]
fn crashes_and_restarts_at_any_point_lose_nothing_and_repeat_nothing() {
    let (mut restarts, mut torn, mut found_whole, mut files) = (0, 0, 0, 0);
    for seed in [1u64, 2] {
        let dir = dir(&format!("crashes-{seed}"));
        let mut rng = Rng::new(0xC4A5_0000 + seed);
        let logs: Vec<Vec<Rec>> = (0..3)
            .map(|partition| log(partition, 45, &mut rng))
            .collect();
        let limit = 1_500;
        let followers = || {
            [
                Follower::new(0, 3),
                Follower::new(1, 5),
                Follower::new(2, 8),
            ]
        };
        let mut sink = open(&dir, limit);
        let mut following = followers();
        // For each partition, the last position a delivery that returned
        // `Ok` took it to. The sink may never be behind it.
        let mut acknowledged = [0u64; 3];
        let mut steps = 0;
        loop {
            let at: Vec<u64> = (0..3)
                .map(|partition| sink.position(partition).unwrap().0)
                .collect();
            for partition in 0..3 {
                assert!(at[partition] >= acknowledged[partition]);
                assert!(at[partition] <= logs[partition].len() as u64);
            }
            if (0..3).all(|partition| at[partition] == logs[partition].len() as u64) {
                break;
            }
            steps += 1;
            assert!(steps < 5_000);
            let partition = rng.below(3) as usize;
            let number = sink.file_number();
            match rng.below(12) {
                // The process stops between batches and starts again.
                0 => {
                    drop(sink);
                    sink = open(&dir, limit);
                    following = followers();
                    restarts += 1;
                }
                // It stops in the middle of writing a batch: some of the
                // batch's bytes are in the file, and none were synced or
                // acknowledged. Now and then the file ends in the zero
                // bytes a power failure can leave.
                1 | 2 => {
                    drop(sink);
                    let rest = &logs[partition][at[partition] as usize..];
                    let batch = &rest[..rest.len().min(rng.range(1, 6) as usize)];
                    let text = common::lines(batch);
                    let cut = rng.below(text.len() as u64 + 1) as usize;
                    append(&file(&dir, number), &text.as_bytes()[..cut]);
                    let mut zeros = 0;
                    if rng.chance(1, 3) {
                        zeros = rng.range(1, 600) as usize;
                        append(&file(&dir, number), &vec![0u8; zeros]);
                    }
                    sink = open(&dir, limit);
                    following = followers();
                    // The whole lines among them are records, and count. So
                    // does a last one that lacks only its line feed, with
                    // nothing after it or one zero byte in its place.
                    let whole = text.as_bytes()[..cut]
                        .iter()
                        .filter(|byte| **byte == b'\n')
                        .count() as u64;
                    let mended = text.as_bytes().get(cut) == Some(&b'\n') && zeros <= 1;
                    assert_eq!(sink.mended_at_open(), mended);
                    assert_eq!(
                        sink.position(partition as PartitionId).unwrap().0,
                        at[partition] + whole + u64::from(mended)
                    );
                    torn += 1;
                    found_whole += whole + u64::from(mended);
                }
                // It stops while the next file is being made, which leaves
                // that file under its temporary name.
                3 => {
                    drop(sink);
                    let tmp = format!("facts-{:06}.jsonl.tmp", number + 1);
                    fs::write(dir.join(tmp), "{\"positions\":[[0,").unwrap();
                    sink = open(&dir, limit);
                    following = followers();
                    assert_eq!(sink.file_number(), number);
                    restarts += 1;
                }
                // It stops after the next file was begun and before a
                // record reached it.
                4 => {
                    drop(sink);
                    let positions: BTreeMap<PartitionId, u64> = (0..3)
                        .filter(|partition| at[*partition] > 0)
                        .map(|partition| (partition as PartitionId, at[partition]))
                        .collect();
                    // Padded to the write unit, as the sink writes it.
                    let header = common::header(&positions);
                    let header = common::padded(&header, 0, common::unit_in(&dir));
                    fs::write(file(&dir, number + 1), header).unwrap();
                    sink = open(&dir, limit);
                    following = followers();
                    assert_eq!(sink.file_number(), number + 1);
                    restarts += 1;
                }
                // Records come again that the sink already has, with new
                // ones after them or without: delivery is at least once.
                5 => {
                    let from = at[partition].saturating_sub(rng.below(5)) as usize;
                    let to = (at[partition] + rng.below(4)).min(logs[partition].len() as u64);
                    let again = &logs[partition][from..to as usize];
                    common::deliver(&mut sink, again).unwrap();
                    acknowledged[partition] = acknowledged[partition].max(to);
                }
                // A follower delivers its next batch.
                _ => {
                    let follower = &mut following[partition];
                    follower.step(&mut sink, &logs[partition]).unwrap();
                    let reached = follower.at.unwrap();
                    acknowledged[partition] = acknowledged[partition].max(reached);
                }
            }
        }
        drop(sink);
        files += common::numbered(&dir, "facts").len();
        check_exact(&dir, &logs);
    }
    // Enough of each happened for the check above to mean something.
    assert!(restarts >= 10, "{restarts} restarts");
    assert!(torn >= 10, "{torn} torn ends");
    assert!(found_whole >= 5, "{found_whole} whole lines found");
    assert!(files >= 10, "{files} files");
}

#[test]
fn whatever_it_is_given_a_sink_can_start_again_from_what_it_wrote() {
    let dir = dir("odd-batches");
    let limit = 600;
    let rec = |partition: PartitionId, lsn: u64, at: u64| Rec {
        partition,
        lsn,
        at,
        key: format!("{partition}/{lsn}").into_bytes(),
        facts: vec![b"fact".to_vec()],
    };
    let odd: Vec<Vec<Rec>> = vec![
        // The same position twice, and positions that go down.
        vec![
            Rec::plain(0, 1),
            Rec::plain(0, 1),
            Rec::plain(0, 3),
            Rec::plain(0, 2),
            Rec::plain(0, 3),
        ],
        // No record has position zero, so one that claims it is never new.
        vec![Rec::plain(1, 0), Rec::plain(1, 1), Rec::plain(2, 0)],
        // Positions that skip ahead, as far as positions go.
        vec![
            Rec::plain(0, 10),
            rec(3, u64::MAX - 1, 7),
            rec(3, u64::MAX, 8),
        ],
        // The largest partition and time, no key, no facts, and bytes that
        // are not text.
        vec![
            Rec {
                partition: u32::MAX,
                lsn: 5,
                at: u64::MAX,
                key: Vec::new(),
                facts: Vec::new(),
            },
            Rec::new(
                u32::MAX,
                6,
                &[0, 159, 146, 150],
                &[b"", &[0xFF; 100], "\u{2028}\u{85}".as_bytes()],
            ),
        ],
        // Partitions in turn, some of the records old by now.
        vec![
            Rec::plain(1, 2),
            Rec::plain(0, 4),
            Rec::plain(1, 3),
            Rec::plain(0, 11),
            Rec::plain(1, 1),
            rec(3, u64::MAX, 9),
        ],
    ];
    // It accepts gaps, as these batches skip ahead in their partitions.
    let mut sink = open_accepting_gaps(&dir, limit);
    let mut expected: Vec<Rec> = Vec::new();
    let mut positions: BTreeMap<PartitionId, u64> = BTreeMap::new();
    let mut repeats = 0;
    for batch in &odd {
        common::deliver(&mut sink, batch).unwrap();
        for record in batch {
            let last = positions.get(&record.partition).copied().unwrap_or(0);
            if record.lsn > last {
                positions.insert(record.partition, record.lsn);
                expected.push(record.clone());
            } else {
                repeats += 1;
            }
        }
        assert_eq!(sink.repeats(), repeats);
        // What it wrote, it reads back at the next start, and agrees.
        drop(sink);
        sink = open_accepting_gaps(&dir, limit);
        for (partition, lsn) in &positions {
            assert_eq!(sink.position(*partition).unwrap(), Lsn(*lsn));
        }
        assert_eq!(sink.position(2).unwrap(), Lsn::ZERO);
        repeats = 0;
    }
    drop(sink);
    assert_eq!(expected.len(), 11);
    assert_eq!(common::read_sink(&dir, "facts"), expected);
}
