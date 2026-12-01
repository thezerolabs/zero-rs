//! The log an engine writes through on a primary, the readers that stop at
//! the replica's read point, and the read point itself.

mod support;

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use zero_rs_cluster::{Bounded, OpenReader, ReadPoint, replicated};
use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_wal::batch::{batch_records, check_batch, decode_batch_header, encode_batch};

use support::Group;

/// A reader over batches kept in memory, by first position, which fails on
/// a damaged batch as a store's reader does.
#[derive(Default)]
struct MapReader {
    batches: BTreeMap<u64, Bytes>,
}

impl LogReader for MapReader {
    fn last(&self) -> Lsn {
        self.batches
            .values()
            .next_back()
            .and_then(|b| decode_batch_header(b).ok())
            .map_or(Lsn::ZERO, |h| h.last())
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let mut at = from;
        let mut count = 0;
        while count < max {
            let Some((&first, bytes)) = self.batches.range(..=at.0).next_back() else {
                break;
            };
            let h = check_batch(bytes).map_err(|e| LogError::Corrupt {
                lsn: Lsn(first),
                detail: e.to_string(),
            })?;
            if h.last() < at {
                break;
            }
            for (k, record) in batch_records(bytes).enumerate() {
                let lsn = Lsn(first + k as u64);
                if lsn < at {
                    continue;
                }
                if count == max {
                    return Ok(at);
                }
                visit(lsn, record)?;
                at = lsn.next();
                count += 1;
            }
        }
        Ok(at)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

fn records(payloads: &[&[u8]]) -> Records {
    let mut r = Records::new();
    for p in payloads {
        r.push(p);
    }
    r
}

/// Batches holding `batches` in turn, from position 1, chained.
fn chain(batches: &[&[&[u8]]]) -> BTreeMap<u64, Bytes> {
    let mut map = BTreeMap::new();
    let (mut first, mut parent) = (1, 0);
    for payloads in batches {
        let mut buf = Vec::new();
        parent = encode_batch(&mut buf, Lsn(first), 1, parent, &records(payloads));
        map.insert(first, Bytes::from(buf));
        first += payloads.len() as u64;
    }
    map
}

fn read_all(r: &mut dyn LogReader, from: Lsn) -> (Lsn, Vec<(u64, Vec<u8>)>) {
    let mut seen = Vec::new();
    let next = r
        .read(from, 100, &mut |lsn, payload| {
            seen.push((lsn.0, payload.to_vec()));
            Ok(())
        })
        .expect("the read succeeds");
    (next, seen)
}

fn nothing() -> OpenReader {
    Arc::new(|| Ok(Box::new(MapReader::default()) as Box<dyn LogReader>))
}

#[test]
fn an_append_through_the_replicated_log_completes_only_once_the_group_commits_it() {
    let mut g = Group::new(3, 41);
    assert!(g.run_until(5_000, |g| g.settled()));
    g.commit_batches(2);
    let p = g.primary().expect("a primary");
    let before = g.replica(p).commit();
    let max = g.replica(p).config().max_batch_bytes;
    let (mut log, feed) = replicated(before, ReadPoint::new(), nothing(), max);
    assert_eq!(log.last(), before);

    let batch = records(&[b"one", b"two"]);
    log.begin_append(&batch).expect("the log takes a batch");
    assert!(
        matches!(log.begin_append(&batch), Err(LogError::Busy)),
        "one append at a time"
    );
    assert!(feed.busy());

    // The backups' disks hold their writes back: the group cannot commit.
    let others: Vec<usize> = (0..3).filter(|&i| i != p).collect();
    for &i in &others {
        g.nodes[i].store.paused = true;
    }
    let first = g.replica(p).head().next();
    let mut seen = None;
    let mut took = false;
    g.call(p, |r, _, out| {
        took = feed.submit(r, out, &mut |at, batch| seen = Some((at, batch.len())));
    });
    assert!(took, "the primary takes the batch");
    assert_eq!(seen, Some((first, 2)), "the batch is seen as it is given");
    let last = g.replica(p).head();
    assert_eq!(last.0, first.0 + 1);
    g.run(100);
    assert!(!feed.settle(g.replica(p)));
    assert!(
        log.poll_append().is_none(),
        "not complete before the group commits it"
    );
    assert_eq!(log.last(), before);

    for &i in &others {
        g.nodes[i].store.paused = false;
    }
    assert!(g.run_until(2_000, |g| g.replica(p).commit() >= last));
    assert!(feed.settle(g.replica(p)));
    assert!(matches!(log.poll_append(), Some(Ok(lsn)) if lsn == last));
    assert_eq!(log.last(), last);
    assert!(!feed.busy());
    assert!(log.poll_append().is_none());
}

#[test]
fn a_batch_given_to_a_replica_that_is_not_the_primary_ends_the_log_naming_the_primary() {
    let mut g = Group::new(3, 42);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().expect("a primary");
    let b = (p + 1) % 3;
    let max = g.replica(b).config().max_batch_bytes;
    let (mut log, feed) = replicated(g.replica(b).commit(), ReadPoint::new(), nothing(), max);
    let batch = records(&[b"one"]);
    log.begin_append(&batch).expect("the log takes a batch");
    let mut took = true;
    g.call(b, |r, _, out| took = feed.submit(r, out, &mut |_, _| {}));
    assert!(!took);
    match log.poll_append() {
        Some(Err(LogError::SteppedDown { leader, .. })) => assert_eq!(leader, Some(p as u16)),
        other => panic!("the append ends as stepped down, not {other:?}"),
    }
    assert!(
        matches!(log.begin_append(&batch), Err(LogError::SteppedDown { .. })),
        "and so does every later one"
    );
    assert!(log.poll_append().is_none());
}

#[test]
fn an_append_in_flight_when_the_replica_steps_down_or_stops_fails() {
    let mut g = Group::new(3, 44);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().expect("a primary");
    let max = g.replica(p).config().max_batch_bytes;
    let commit = g.replica(p).commit();
    let (mut log, feed) = replicated(commit, ReadPoint::new(), nothing(), max);
    for &i in &[(p + 1) % 3, (p + 2) % 3] {
        g.nodes[i].store.paused = true;
    }
    log.begin_append(&records(&[b"one"])).expect("taken");
    g.call(p, |r, _, out| assert!(feed.submit(r, out, &mut |_, _| {})));
    feed.step_down(9, Some(2));
    match log.poll_append() {
        Some(Err(LogError::SteppedDown { view, leader })) => {
            assert_eq!((view, leader), (9, Some(2)));
        }
        other => panic!("the append fails as stepped down, not {other:?}"),
    }
    assert_eq!(log.last(), commit, "nothing more is durable");

    let (mut log, feed) = replicated(commit, ReadPoint::new(), nothing(), max);
    log.begin_append(&records(&[b"two"])).expect("taken");
    feed.stop();
    assert!(matches!(log.poll_append(), Some(Err(LogError::Stopped))));
    assert!(matches!(
        log.begin_append(&records(&[b"three"])),
        Err(LogError::Stopped)
    ));
}

#[test]
fn a_reader_stops_at_the_read_point_which_never_moves_back() {
    let map = chain(&[&[b"a", b"b"], &[b"c"], &[b"d", b"e"]]);
    let point = ReadPoint::new();
    let mut r = Bounded::new(Box::new(MapReader { batches: map }), point.clone());
    assert_eq!(r.last(), Lsn::ZERO);
    assert_eq!(read_all(&mut r, Lsn(1)), (Lsn(1), vec![]));

    point.set(Lsn(3));
    assert_eq!(r.last(), Lsn(3));
    let (next, seen) = read_all(&mut r, Lsn(1));
    assert_eq!(next, Lsn(4));
    assert_eq!(
        seen,
        vec![(1, b"a".to_vec()), (2, b"b".to_vec()), (3, b"c".to_vec())]
    );
    assert_eq!(read_all(&mut r, Lsn(4)), (Lsn(4), vec![]));

    point.set(Lsn(5));
    point.set(Lsn(2));
    assert_eq!(point.get(), Lsn(5), "the point never moves back");
    let (next, seen) = read_all(&mut r, Lsn(4));
    assert_eq!(next, Lsn(6));
    assert_eq!(seen, vec![(4, b"d".to_vec()), (5, b"e".to_vec())]);

    // A short read stops where it is told to.
    let mut first = Vec::new();
    let next = r
        .read(Lsn(1), 1, &mut |lsn, _| {
            first.push(lsn.0);
            Ok(())
        })
        .expect("read");
    assert_eq!((next, first), (Lsn(2), vec![1]));

    // Asking to release does not release: the replica's driver decides.
    r.release_before(Lsn(4)).expect("a wish");
    assert_eq!(point.release_wanted(), Lsn(4));
    assert_eq!(read_all(&mut r, Lsn(1)).1.len(), 5);
}

#[test]
fn a_damaged_batch_below_the_read_point_reads_as_nothing_yet_and_is_reported() {
    let mut map = chain(&[&[b"a", b"b"], &[b"c"], &[b"d", b"e"]]);
    let mut damaged = map[&3].to_vec();
    let end = damaged.len() - 1;
    damaged[end] ^= 0x40;
    map.insert(3, Bytes::from(damaged));
    let point = ReadPoint::new();
    point.set(Lsn(5));
    let mut r = Bounded::new(Box::new(MapReader { batches: map }), point.clone());
    assert_eq!(point.take_suspect(), None);

    let (next, seen) = read_all(&mut r, Lsn(1));
    assert_eq!(next, Lsn(3), "what came before the damage stands");
    assert_eq!(seen.len(), 2);
    assert_eq!(point.take_suspect(), Some(Lsn(3)));
    assert_eq!(point.take_suspect(), None, "taken once");

    assert_eq!(
        read_all(&mut r, Lsn(3)),
        (Lsn(3), vec![]),
        "no error: the batch is to be repaired"
    );
    assert_eq!(point.take_suspect(), Some(Lsn(3)));

    // An error of the reader's caller is the caller's, and passes through.
    let failed = r.read(Lsn(1), 100, &mut |lsn, _| {
        Err(LogError::Corrupt {
            lsn,
            detail: "the caller could not apply it".into(),
        })
    });
    assert!(matches!(failed, Err(LogError::Corrupt { lsn, .. }) if lsn == Lsn(1)));
    assert_eq!(point.take_suspect(), None);
}

#[test]
fn the_readable_point_waits_for_the_commit_point_and_for_the_replicas_own_write() {
    let mut g = Group::new(3, 43);
    assert!(g.run_until(5_000, |g| g.settled()));
    g.commit_batches(2);
    assert!(g.run_until(2_000, |g| g.settled()));
    for i in 0..3 {
        let r = g.replica(i);
        assert_eq!(r.readable(), r.commit());
        assert_eq!(r.readable(), r.head());
    }
    let p = g.primary().expect("a primary");
    let before = g.replica(p).readable();

    // The primary's own disk holds the write back; the backups commit it.
    g.nodes[p].store.paused = true;
    let last = g.submit(p, &[b"held back"]).expect("taken");
    assert!(g.run_until(2_000, |g| g.replica(p).commit() >= last));
    assert_eq!(
        g.replica(p).readable(),
        before,
        "committed, but not yet written here"
    );
    g.nodes[p].store.paused = false;
    assert!(g.run_until(2_000, |g| g.replica(p).readable() >= last));

    // A batch the primary has written and nobody has committed is not
    // readable anywhere.
    let others: Vec<usize> = (0..3).filter(|&i| i != p).collect();
    for &i in &others {
        g.nodes[i].store.paused = true;
    }
    let next = g.submit(p, &[b"uncommitted"]).expect("taken");
    g.run(100);
    assert!(g.replica(p).head() >= next);
    assert!(g.replica(p).commit() < next);
    for i in 0..3 {
        assert!(g.replica(i).readable() < next);
        assert!(g.replica(i).readable() <= g.replica(i).commit());
    }
}

#[test]
fn a_batch_a_reader_found_damaged_is_read_back_and_repaired() {
    // Nothing else reads the log back: only the report finds the damage.
    let mut g = Group::tuned(3, 45, |c| c.scrub_interval = 0);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(3);
    assert!(g.run_until(2_000, |g| g.settled()));
    let p = g.primary().expect("a primary");
    let b = (p + 1) % 3;
    let (lsn, _) = committed[1];
    let first = lsn.0;
    g.nodes[b].store.damage_body(first);
    let found = g.replica(b).counters().found_faulty;
    g.call(b, |r, _, out| {
        r.suspect(lsn, out);
        // A second report while the first is being read back adds nothing.
        let given = out.len();
        r.suspect(lsn, out);
        assert_eq!(out.len(), given);
    });
    assert!(g.run_until(2_000, |g| {
        g.replica(b).counters().found_faulty > found && g.settled()
    }));
    assert!(
        check_batch(&g.nodes[b].store.batches[&first]).is_ok(),
        "repaired from a peer"
    );
}
