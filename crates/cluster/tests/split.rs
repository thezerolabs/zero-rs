//! A store that tells where a batch starts only by the batch's header
//! cannot tell two neighbouring batches apart once both headers are lost: it
//! reports the run as one batch without a header. The replica learns where
//! each batch of the run ends from the headers of the log it follows. It
//! splits the run there and repairs each part in its place, the first at
//! the start of the run.

mod support;

use support::Group;
use zr_core::Lsn;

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
