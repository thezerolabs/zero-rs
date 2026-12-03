//! A release and a catch-up agree on where the log starts.
//!
//! A backup that starts beside a damaged batch below its commit point
//! catches up with its primary from below that batch, and repairs the batch
//! by its chain hash meanwhile. Once the batch is whole the backup may
//! release its log up to its commit point, past where its catch-up stands.
//! The catch-up then goes on from the log's new start: what the primary
//! shows of positions the log no longer holds is not something that differs
//! from it (D328).

mod support;

use support::Group;
use zero_rs_cluster::{Body, Message};
use zr_core::Lsn;
use zr_wal::SuperblockState;

/// The messages of the group sent to replica `to` from `from` while
/// recording, that `pick` takes.
fn sent_to(g: &Group, from: usize, to: usize, pick: impl Fn(&Body) -> bool) -> Vec<Message> {
    g.sent
        .iter()
        .filter(|(f, t, m, _)| *f as usize == from && *t as usize == to && pick(&m.body))
        .map(|(_, _, m, _)| m.clone())
        .collect()
}

#[test]
fn a_backup_that_releases_its_log_past_where_its_catch_up_stands_goes_on_from_the_new_start() {
    let mut g = Group::new(3, 71);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(12);
    assert!(g.run_until(1_000, |g| g.settled()));
    let p = g.primary().expect("a primary");
    let b = (0..3).find(|&i| i != p).expect("a backup");
    let (top, top_hash) = committed[11];

    // The backup stops with all twelve batches committed and recorded so in
    // its superblock, and its disk destroys the header of batch 4: its
    // chain hash is still known, from the parent batch 5 names.
    g.crash(b);
    let sb = g.nodes[b].store.superblock.expect("a superblock");
    g.nodes[b].store.superblock = Some(SuperblockState {
        commit_lsn: top,
        commit_chain_hash: top_hash,
        ..sb
    });
    g.nodes[b].store.damage_header(4);

    // From now on nothing reaches the backup but what the test hands it,
    // and every message is kept.
    for (i, to) in g.blocked.iter_mut().enumerate() {
        to[b] = i != b;
    }
    g.recording = true;
    g.start(b);
    assert_eq!(g.replica(b).commit(), top);
    assert_eq!(g.replica(b).first_faulty(), Some(Lsn(4)));

    // It hears its primary: it follows it, from below the batch it cannot
    // read, and asks for the headers after position 3.
    assert!(g.run_until(200, |g| {
        !sent_to(g, p, b, |m| matches!(m, Body::Commit { .. })).is_empty()
    }));
    let commit = sent_to(&g, p, b, |m| matches!(m, Body::Commit { .. }))[0].clone();
    g.call(b, |r, now, out| r.receive(now, commit, out));
    g.exchange();
    g.exchange();
    let answer = sent_to(&g, p, b, |m| matches!(m, Body::Headers { after: 3, .. }));
    let answer = answer.first().expect("the primary answered from 3").clone();

    // The batch is repaired by its chain hash, and the log can be read up
    // to the commit point.
    let repair = g
        .sent
        .iter()
        .filter(|(_, t, _, _)| *t as usize == b)
        .map(|(_, _, m, _)| m.clone())
        .find(|m| {
            matches!(
                &m.body,
                Body::Repair {
                    first: 4,
                    frame: Some(_),
                    ..
                }
            )
        })
        .expect("a peer sent the batch");
    g.call(b, |r, now, out| r.receive(now, repair, out));
    g.exchange();
    assert_eq!(g.replica(b).faulty(), 0);
    assert_eq!(g.replica(b).readable(), top);

    // Its standby has a snapshot at the commit point, and it releases its
    // log up to there, past the position its catch-up stands at.
    g.nodes[b].store.save_snapshot(top.0, b"the state at 12");
    g.call(b, |r, _, _| r.snapshot_saved(top));
    let released_at = g.sent.len();
    g.call(b, |r, now, out| r.release(now, top, out));
    assert_eq!(g.replica(b).base(), top);
    g.exchange();
    assert_eq!(g.nodes[b].store.released, vec![top.0]);

    // The answer to what it asked before the release arrives now. Its
    // headers name positions the log released, which is no difference
    // between the two logs.
    g.call(b, |r, now, out| r.receive(now, answer, out));
    assert_eq!(
        g.replica(b).counters().anomalies,
        0,
        "headers of released positions counted as anomalies"
    );

    // The catch-up goes on from the new start: the group settles, and the
    // backup takes the batches committed next. Whatever it asks its primary
    // for from now on lies at or past its log's start.
    for to in g.blocked.iter_mut() {
        to[b] = false;
    }
    assert!(g.run_until(2_000, |g| g.settled()));
    assert_eq!(g.replica(b).counters().anomalies, 0);
    assert_eq!(g.replica(b).base(), top);
    let more = g.commit_batches(2);
    assert!(g.run_until(1_000, |g| g.settled()));
    for &(lsn, hash) in &more {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
    assert_eq!(g.replica(b).counters().anomalies, 0);
    let asked: Vec<u64> = g.sent[released_at..]
        .iter()
        .filter(|(f, _, _, _)| *f as usize == b)
        .filter_map(|(_, _, m, _)| match m.body {
            Body::HeadersRequest { after } => Some(after),
            _ => None,
        })
        .collect();
    assert!(
        asked.iter().all(|&after| after >= top.0),
        "it asked from below its log's start: {asked:?}"
    );
}
