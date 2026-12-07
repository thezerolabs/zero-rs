//! A store that tells where a batch starts only by the batch's header
//! cannot tell two neighbouring batches apart once both headers are lost: it
//! reports the run as one batch without a header. The replica learns where
//! each batch of the run ends from the headers of the log it follows. It
//! splits the run there and repairs each part in its place, the first at
//! the start of the run.

mod support;

use support::{CLUSTER, Group};
use zero_rs_cluster::{Body, Message};
use zr_core::Lsn;
use zr_wal::batch::check_batch;

/// A settled group of three with a batch committed for each of `sizes`,
/// of that many records. Returns the first and last position of each.
fn group_with_batches(seed: u64, sizes: &[usize]) -> (Group, Vec<(u64, u64)>) {
    let mut g = Group::tuned(3, seed, |c| c.commit_every = 1);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    let mut batches = Vec::new();
    for (k, &size) in sizes.iter().enumerate() {
        let p = g.primary().expect("a primary");
        let payloads: Vec<String> = (0..size).map(|j| format!("batch {k} record {j}")).collect();
        let records: Vec<&[u8]> = payloads.iter().map(|s| s.as_bytes()).collect();
        let last = g.submit(p, &records).expect("the primary takes it");
        assert!(
            g.run_until(2_000, |g| g.replica(p).commit() >= last),
            "batch {k} is committed"
        );
        batches.push((last.0 + 1 - size as u64, last.0));
    }
    assert!(g.run_until(2_000, |g| g.settled()), "the group settles");
    g.run(20);
    (g, batches)
}

/// Stops replica `i` and makes the header of each batch of `run`
/// unreadable on its disk, which reports such a run as one batch.
fn lose_headers(g: &mut Group, i: usize, run: &[(u64, u64)]) {
    g.crash(i);
    for &(first, _) in run {
        g.nodes[i].store.damage_header(first);
    }
    g.nodes[i].store.runs_as_one = true;
}

/// The batches of replica `i`'s log as it knows them: first position, last
/// position, whether the chain hash is known, whether it is whole.
fn known(g: &Group, i: usize) -> Vec<(u64, u64, bool, bool)> {
    g.replica(i)
        .batches()
        .map(|b| (b.first.0, b.last.0, b.hash.is_some(), b.intact))
        .collect()
}

/// Replica `i` holds every batch whole, with the bytes replica `p` holds,
/// and knows each for what it is.
fn assert_whole(g: &Group, i: usize, p: usize, batches: &[(u64, u64)]) {
    let whole: Vec<_> = batches.iter().map(|&(f, l)| (f, l, true, true)).collect();
    assert_eq!(known(g, i), whole);
    for &(first, last) in batches {
        assert_eq!(
            g.nodes[i].store.batches[&first], g.nodes[p].store.batches[&first],
            "the batch at {first}"
        );
        assert_eq!(
            g.replica(i).hash_at(Lsn(last)),
            g.replica(p).hash_at(Lsn(last))
        );
    }
    assert_eq!(g.replica(i).faulty(), 0);
    assert_eq!(g.replica(i).counters().anomalies, 0);
    assert!(g.nodes[i].store.truncated.is_empty(), "nothing was cut off");
}

#[test]
fn a_run_of_two_batches_without_headers_is_split_where_the_first_ends_and_both_are_repaired() {
    let (mut g, batches) = group_with_batches(81, &[1, 3, 2, 4, 1, 2]);
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    let run = [batches[2], batches[3]];
    lose_headers(&mut g, b, &run);

    // The store reports one batch where the two are.
    let found = g.nodes[b].store.boot().batches;
    assert_eq!(found.len(), batches.len() - 1);
    let at = found.iter().position(|f| f.first == run[0].0).unwrap();
    assert!(found[at].header.is_none() && !found[at].intact);
    assert_eq!(found[at + 1].first, batches[4].0);

    // The replica takes it for one: the batch after it says what its chain
    // hash is, and nothing says that a batch ends inside it.
    g.start(b);
    let mut expected: Vec<_> = batches.iter().map(|&(f, l)| (f, l, true, true)).collect();
    expected[2] = (run[0].0, run[1].1, true, false);
    expected.remove(3);
    assert_eq!(known(&g, b), expected);
    assert_eq!(g.replica(b).hash_at(Lsn(run[0].1)), None);

    assert!(
        g.run_until(10_000, |g| g.settled()),
        "the run is repaired: {:?}",
        known(&g, b)
    );
    assert_whole(&g, b, p, &batches);
    assert_eq!(g.replica(b).counters().repaired, 2);
    assert_eq!(g.replica(b).counters().splits, 1);

    // And its disk now holds two batches there, each with its header.
    g.crash(b);
    let found = g.nodes[b].store.boot().batches;
    assert_eq!(found.len(), batches.len());
    assert!(found.iter().all(|f| f.intact && f.header.is_some()));
    g.start(b);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
}

#[test]
fn a_run_of_three_batches_at_the_start_of_the_log_is_split_twice() {
    let (mut g, batches) = group_with_batches(82, &[2, 1, 3, 2, 1]);
    let p = g.primary().unwrap();
    let b = (p + 2) % 3;
    let run = [batches[0], batches[1], batches[2]];
    lose_headers(&mut g, b, &run);
    g.start(b);
    assert_eq!(
        known(&g, b)[0],
        (run[0].0, run[2].1, true, false),
        "one batch where the three are"
    );
    assert!(
        g.run_until(10_000, |g| g.settled()),
        "the run is repaired: {:?}",
        known(&g, b)
    );
    assert_whole(&g, b, p, &batches);
    assert_eq!(g.replica(b).counters().repaired, 3);
    assert_eq!(g.replica(b).counters().splits, 2);
}

#[test]
fn a_run_before_the_last_batch_of_the_log_is_split_though_its_chain_hash_is_not_known() {
    let (mut g, batches) = group_with_batches(83, &[1, 2, 2, 3, 2]);
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    // The last three batches: the store reports the first two as one, and
    // the last by itself. No header says what the chain hash of the run is,
    // and the superblock's commit point gives the last batch its end.
    let run = [batches[2], batches[3], batches[4]];
    lose_headers(&mut g, b, &run);
    assert_eq!(
        g.nodes[b].store.superblock.unwrap().commit_lsn,
        Lsn(run[2].1)
    );
    g.start(b);
    assert_eq!(
        known(&g, b)[2..],
        [
            (run[0].0, run[1].1, false, false),
            (run[2].0, run[2].1, true, false)
        ]
    );
    assert!(
        g.run_until(10_000, |g| g.settled()),
        "the run is repaired: {:?}",
        known(&g, b)
    );
    assert_whole(&g, b, p, &batches);
    assert_eq!(g.replica(b).counters().repaired, 3);
    assert_eq!(g.replica(b).counters().splits, 1);
}

#[test]
fn a_primary_started_again_with_such_a_run_has_it_split_and_repaired_by_the_primary_it_then_follows()
 {
    let (mut g, batches) = group_with_batches(84, &[2, 2, 3, 1, 2]);
    let old = g.primary().unwrap();
    let run = [batches[1], batches[2]];
    lose_headers(&mut g, old, &run);
    g.start(old);
    assert!(
        g.run_until(10_000, |g| g.settled()),
        "the run is repaired: {:?}",
        known(&g, old)
    );
    let p = g.primary().unwrap();
    assert_ne!(p, old, "a primary started again hands its view on");
    assert_whole(&g, old, p, &batches);
    assert_eq!(g.replica(old).counters().repaired, 2);
    assert_eq!(g.replica(old).counters().splits, 1);
}

#[test]
fn a_single_batch_without_a_header_is_repaired_as_one_batch() {
    let (mut g, batches) = group_with_batches(85, &[2, 3, 1, 2]);
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    lose_headers(&mut g, b, &[batches[1]]);
    g.start(b);
    assert_eq!(known(&g, b)[1], (batches[1].0, batches[1].1, true, false));
    assert!(g.run_until(10_000, |g| g.settled()), "it is repaired");
    assert_whole(&g, b, p, &batches);
    assert_eq!(g.replica(b).counters().repaired, 1);
    assert_eq!(g.replica(b).counters().splits, 0);
}

/// A settled group of three whose log holds batches at 1 to 3, 4 to 6, 7 to
/// 9 and 10 to 12, all committed. The backup that leads the next view
/// starts again with the batches at 4 to 9 reported as one, the primary
/// stops, and the backup takes the next view with its own log: both logs it
/// is chosen from are of the same view and head, and a tie keeps its own.
/// It follows no log, so no header is shown to it. Returns the group, the
/// stopped primary, the new one, the other backup and the batches.
fn primary_with_a_run(seed: u64) -> (Group, usize, usize, usize, Vec<(u64, u64)>) {
    let (mut g, batches) = group_with_batches(seed, &[3, 3, 3, 3]);
    assert_eq!(batches, [(1, 3), (4, 6), (7, 9), (10, 12)]);
    let old = g.primary().unwrap();
    let view = g.replica(old).view();
    let (b, c) = ((old + 1) % 3, (old + 2) % 3);
    lose_headers(&mut g, b, &[batches[1], batches[2]]);
    g.crash(old);
    g.start(b);
    assert_eq!(known(&g, b)[1], (4, 9, true, false));
    g.recording = true;
    assert!(
        g.run_until(10_000, |g| g.primary() == Some(b)),
        "it leads the next view"
    );
    assert_eq!(g.replica(b).view(), view + 1);
    assert_eq!(known(&g, b)[1], (4, 9, true, false), "the run is one batch");
    (g, old, b, c, batches)
}

#[test]
fn a_primary_that_took_its_view_with_its_own_log_learns_where_the_batches_of_its_run_end_from_a_peer()
 {
    let (mut g, old, b, c, batches) = primary_with_a_run(86);
    g.recording = false;

    // With the old primary still down a write needs the new primary's own
    // copy: it learns from the backup where the batches of the run end,
    // splits it there and has both parts written again.
    let last = g
        .submit(b, &[b"after the run".as_slice()])
        .expect("the primary takes it");
    assert!(
        g.run_until(5_000, |g| g.replica(b).commit() >= last),
        "the write is committed with one backup down: {:?}",
        known(&g, b)
    );
    let mut all = batches.clone();
    all.push((last.0, last.0));
    assert!(g.run_until(2_000, |g| g.replica(c).commit() >= last));
    assert_whole(&g, b, c, &all);
    assert_eq!(g.replica(b).counters().repaired, 2);
    assert_eq!(g.replica(b).counters().splits, 1);

    // The old primary comes back and the group settles.
    g.start(old);
    assert!(g.run_until(10_000, |g| g.settled()), "the group settles");
    assert_whole(&g, old, b, &all);
}

#[test]
fn a_primary_takes_no_headers_for_its_run_that_do_not_lead_to_the_chain_hash_it_knows_at_its_end() {
    let (mut g, _, b, c, batches) = primary_with_a_run(87);
    // Wait for its request for the headers that follow the batch before
    // the run.
    let asked = |g: &Group| {
        g.sent.iter().find_map(|(from, to, m, _)| match m.body {
            Body::HeadersRequest { after } if *from as usize == b && after == 3 => Some(*to),
            _ => None,
        })
    };
    assert!(g.run_until(2_000, |g| asked(g).is_some()), "it asks a peer");
    let peer = asked(&g).unwrap() as usize;
    g.recording = false;

    // The peer's headers for the run, the second changed: it follows the
    // first, but its chain hash is not the one the batch after the run
    // names.
    let header = |first: u64| check_batch(&g.nodes[c].store.batches[&first]).unwrap();
    let (h1, own, h3) = (header(4), header(7), header(10));
    let mut h2 = own;
    h2.body_crc ^= 1;
    assert_eq!(h2.parent, h1.hash());
    assert_ne!(h2.hash(), h3.parent);
    let view = g.replica(b).view();
    let after_hash = g.replica(b).hash_at(Lsn(3)).unwrap();
    let answer = |g: &mut Group, headers| {
        let body = Body::Headers {
            normal: true,
            log_view: view,
            head: 12,
            head_hash: h3.hash(),
            after: 3,
            after_hash,
            base: 0,
            base_hash: 0,
            headers,
        };
        g.call(b, |r, now, out| {
            let message = Message::new(CLUSTER, 0, peer as u16, view, body);
            r.receive(now, message, out)
        });
    };
    answer(
        &mut g,
        vec![
            zero_rs_cluster::MarkedHeader::plain(h1),
            zero_rs_cluster::MarkedHeader::plain(h2),
        ],
    );
    assert_eq!(known(&g, b)[1], (4, 9, true, false), "nothing was taken");
    assert_eq!(g.replica(b).counters().splits, 0);
    assert_eq!(g.replica(b).counters().anomalies, 0);

    // The same answer with the peer's own headers is taken at once.
    answer(
        &mut g,
        vec![
            zero_rs_cluster::MarkedHeader::plain(h1),
            zero_rs_cluster::MarkedHeader::plain(own),
        ],
    );
    assert_eq!(known(&g, b)[1], (4, 6, true, false), "the run was split");
    assert_eq!(known(&g, b)[2], (7, 9, true, false));
    assert_eq!(g.replica(b).counters().splits, 1);

    // Both parts are written again from the peers.
    assert!(
        g.run_until(5_000, |g| g.replica(b).faulty() == 0),
        "the run is repaired: {:?}",
        known(&g, b)
    );
    assert_eq!(g.replica(b).counters().splits, 1);
    assert_whole(&g, b, c, &batches);
}

#[test]
fn a_run_across_the_commit_point_of_the_superblock_is_cut_there_and_what_lies_above_is_not_kept() {
    let (mut g, batches) = group_with_batches(88, &[2, 2]);
    assert_eq!(batches, [(1, 2), (3, 4)]);
    let p = g.primary().unwrap();
    let hash = |g: &Group, i: usize, lsn: u64| g.replica(i).hash_at(Lsn(lsn));
    let committed = [hash(&g, p, 2), hash(&g, p, 4)];

    // The primary takes two batches that reach no one, its store writes
    // them, and it stops: its superblock's commit point is 4.
    g.isolate(p, true);
    g.submit(p, &[b"x one".as_slice(), b"x two".as_slice()])
        .unwrap();
    g.submit(p, &[b"x three".as_slice()]).unwrap();
    g.exchange();
    g.crash(p);
    assert_eq!(g.nodes[p].store.superblock.unwrap().commit_lsn, Lsn(4));
    assert_eq!(g.nodes[p].store.batches.len(), 4);

    // The others go on without it and commit other batches over the same
    // positions.
    let others: Vec<usize> = (0..3).filter(|&i| i != p).collect();
    assert!(g.run_until(10_000, |g| g.settled_among(&others)));
    let q = g.primary().unwrap();
    let y = g
        .submit(
            q,
            &[
                b"y one".as_slice(),
                b"y two".as_slice(),
                b"y three".as_slice(),
            ],
        )
        .unwrap();
    assert!(g.run_until(2_000, |g| g.settled_among(&others)));
    assert_eq!(y, Lsn(7));

    // The batch that ends at the commit point and the one after it lose
    // their headers, and the store reports the two as one batch over 3 to
    // 6, across the commit point; the batch at 7 is the last.
    g.nodes[p].store.damage_header(3);
    g.nodes[p].store.damage_header(5);
    g.nodes[p].store.runs_as_one = true;
    let found = g.nodes[p].store.boot().batches;
    let firsts: Vec<u64> = found.iter().map(|f| f.first).collect();
    assert_eq!(firsts, [1, 3, 7]);

    // It starts: the part up to the commit point is committed, and takes
    // the superblock's chain hash; the part above is not known to be.
    g.isolate(p, false);
    g.start(p);
    assert_eq!(
        known(&g, p),
        [
            (1, 2, true, true),
            (3, 4, true, false),
            (5, 6, true, false),
            (7, 7, true, true)
        ]
    );
    assert_eq!(hash(&g, p, 4), committed[1]);

    // It follows the view the group chose: the part above the commit point
    // goes with what follows it, and the part below is written again.
    assert!(
        g.run_until(10_000, |g| g.settled()),
        "the group settles: {:?}",
        known(&g, p)
    );
    assert_eq!(known(&g, p), known(&g, q));
    assert_eq!([hash(&g, p, 2), hash(&g, p, 4)], committed);
    assert_eq!(hash(&g, p, 7), hash(&g, q, 7));
    assert_eq!(hash(&g, p, 6), None, "nothing of the batches it took alone");
    assert_eq!(g.nodes[p].store.truncated, [4]);
    assert_eq!(g.replica(p).counters().anomalies, 0);
    assert_eq!(g.nodes[p].store.batches, g.nodes[q].store.batches);
}
