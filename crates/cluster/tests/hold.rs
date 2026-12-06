//! What a replica keeps of its log for a peer that catches up from it. Each
//! request of a catch-up names a position: the base of the snapshot asked
//! for, or a margin of batches below the headers or the batch asked for. The
//! replica keeps its log after the lowest position the peer named, raised as
//! the peer asks for later batches or acknowledges afresh. The hold ends
//! when its peer falls silent, and gives way, counted, once the batches or
//! the bytes it keeps reach what the configuration gives it, or once its
//! peer has asked for nothing new for as long as a hold lasts, so that the
//! log is released and refuses no command for it. Where the configuration
//! gives a peer no room, a peer that asked for a snapshot has the log kept
//! for it for an election timeout, while the log has room for a pipeline
//! beside what it holds.

mod support;

use support::{CLUSTER, Group, MS, Store};
use zero_rs_cluster::{Body, Config, DiskOp, Message};
use zr_core::Lsn;
use zr_wal::batch::decode_batch_header;

/// How long a hold lasts after its peer's last request, at the default
/// request timeout of 100 ms: four tries, each sixteen request timeouts.
const HOLD: u64 = 6_400 * MS;

/// Delivers `body` to replica `to` as if replica `from` had sent it in
/// `to`'s view.
fn ask(g: &mut Group, to: usize, from: usize, body: Body) {
    let message = Message {
        cluster_id: CLUSTER,
        partition: 0,
        from: from as u16,
        view: g.replica(to).view(),
        body,
    };
    g.call(to, |r, now, out| r.receive(now, message, out));
}

/// The position replica `i` keeps its log after for `peer`, if it holds its
/// log for it.
fn hold(g: &Group, i: usize, peer: usize) -> Option<u64> {
    g.replica(i)
        .holds()
        .find(|&(p, _)| p as usize == peer)
        .map(|(_, need)| need.0)
}

/// Asks replica `i` to release its log as far as its commit point, lets the
/// release be carried out, and returns where its log then starts.
fn release(g: &mut Group, i: usize) -> u64 {
    let upto = g.replica(i).commit();
    g.call(i, |r, now, out| r.release(now, upto, out));
    g.exchange();
    g.replica(i).base().0
}

/// The holds that gave way at replica `i`.
fn yielded(g: &Group, i: usize) -> u64 {
    g.replica(i).counters().holds_yielded
}

/// A settled group of three, each configuration changed by `tune`, with a
/// backup stopped and then `count` batches of one record committed. The
/// tests ask for the stopped backup: what is sent to it is lost. Returns the
/// group, its primary, the backup that is up and the one that is stopped.
fn with_a_peer_away(
    seed: u64,
    tune: impl Fn(&mut Config) + 'static,
    count: usize,
) -> (Group, usize, usize, usize) {
    let mut g = Group::tuned(3, seed, tune);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let (b, s) = ((p + 1) % 3, (p + 2) % 3);
    g.crash(b);
    g.commit_batches(count);
    // Heartbeats tell the backup that is up the commit point.
    g.run(200);
    let head = g.replica(p).head();
    for i in [p, s] {
        assert!(
            g.batches(i).iter().all(|batch| batch.first == batch.last),
            "each batch holds one position"
        );
        assert_eq!(g.replica(i).commit(), head);
    }
    (g, p, s, b)
}

/// A room of 20 batches for a peer, a margin of 4 below what it asks for
/// (twice a window of 2), and a log that refuses nothing below 60 batches.
fn room_of_twenty(c: &mut Config) {
    c.max_batches = 64;
    c.pipeline = 4;
    c.fetch_window = 2;
    c.catch_up_room = Some(20);
}

#[test]
fn a_hold_ends_when_the_batches_it_keeps_reach_the_room_and_is_counted_once() {
    let (mut g, p, _, b) = with_a_peer_away(201, room_of_twenty, 10);
    let head = g.replica(p).head().0;
    ask(&mut g, p, b, Body::HeadersRequest { after: head - 1 });
    let need = head - 5;
    assert_eq!(
        hold(&g, p, b),
        Some(need),
        "four batches below what it asks after"
    );
    assert_eq!(release(&mut g, p), need, "the log is kept after the hold");
    // With up to 19 batches after it, the hold stands.
    while g.replica(p).head().0 < need + 19 {
        g.commit_batches(1);
        let after = g.replica(p).head().0 - need;
        assert_eq!(
            release(&mut g, p),
            need,
            "with {after} batches after the hold"
        );
    }
    assert_eq!(yielded(&g, p), 0);
    // At 20 it gives way: the log is released past it, and it is counted.
    g.commit_batches(1);
    let commit = g.replica(p).commit().0;
    assert_eq!(release(&mut g, p), commit, "with 20 batches after the hold");
    assert_eq!(hold(&g, p, b), None);
    assert_eq!(yielded(&g, p), 1);
    // Once: releasing again counts nothing more.
    g.commit_batches(2);
    let commit = g.replica(p).commit().0;
    assert_eq!(release(&mut g, p), commit);
    assert_eq!(yielded(&g, p), 1);
    // A request for what the log no longer holds makes no hold.
    ask(&mut g, p, b, Body::HeadersRequest { after: need });
    assert_eq!(hold(&g, p, b), None);
    // One inside the room makes a new hold: a new round.
    g.commit_batches(6);
    let head = g.replica(p).head().0;
    ask(&mut g, p, b, Body::HeadersRequest { after: head });
    assert_eq!(hold(&g, p, b), Some(head - 4));
    assert_eq!(yielded(&g, p), 1);
}

/// The most bytes a hold may keep here.
const CAP: u64 = 4_000;

/// A room of 1,000 batches for a peer and a cap of `CAP` bytes, which some
/// dozens of batches of one record reach first.
fn cap_in_bytes(c: &mut Config) {
    c.max_batches = 4_096;
    c.catch_up_room = Some(1_000);
    c.catch_up_bytes = CAP;
}

/// The bytes of the batches after position `pos` that replica `i`'s store
/// holds, as their headers give them.
fn bytes_after(g: &Group, i: usize, pos: u64) -> u64 {
    g.nodes[i]
        .store
        .batches
        .range(pos + 1..)
        .map(|(_, frame)| decode_batch_header(frame).expect("a batch").len() as u64)
        .sum()
}

#[test]
fn a_hold_ends_when_the_bytes_it_keeps_reach_the_cap_before_the_batches_do() {
    let (mut g, p, _, b) = with_a_peer_away(202, cap_in_bytes, 20);
    let head = g.replica(p).head().0;
    ask(&mut g, p, b, Body::HeadersRequest { after: head });
    let need = head - 16;
    assert_eq!(hold(&g, p, b), Some(need), "two windows of 8 below");
    assert_eq!(release(&mut g, p), need);
    loop {
        g.commit_batches(1);
        let bytes = bytes_after(&g, p, need);
        let batches = g.replica(p).head().0 - need;
        assert!(batches < 1_000, "the cap in bytes was not reached first");
        if bytes < CAP {
            assert_eq!(
                release(&mut g, p),
                need,
                "with {bytes} bytes after the hold"
            );
            assert_eq!(yielded(&g, p), 0);
        } else {
            let commit = g.replica(p).commit().0;
            assert_eq!(
                release(&mut g, p),
                commit,
                "with {bytes} bytes in {batches} batches after the hold"
            );
            assert_eq!((hold(&g, p, b), yielded(&g, p)), (None, 1));
            break;
        }
    }
}

#[test]
fn a_hold_ends_when_its_peer_falls_silent() {
    let (mut g, p, _, b) = with_a_peer_away(203, |_: &mut Config| {}, 40);
    let head = g.replica(p).head().0;
    ask(&mut g, p, b, Body::HeadersRequest { after: head });
    let asked = g.now;
    let need = head - 16;
    assert_eq!(hold(&g, p, b), Some(need));
    g.commit_batches(4);
    // Until 6.4 s after the request, the log is kept after the hold.
    while g.now + 400 * MS < asked + HOLD {
        let since = (g.now - asked) / MS;
        assert_eq!(release(&mut g, p), need, "{since} ms after the request");
        g.run(400);
    }
    g.run(((asked + HOLD - MS - g.now) / MS) as usize);
    assert_eq!(g.now, asked + HOLD - MS);
    assert_eq!(
        release(&mut g, p),
        need,
        "a millisecond before the hold ends"
    );
    // Then it ends, and the log is released as far as it may be. A hold that
    // ends with its peer's silence did not give way.
    g.step();
    let commit = g.replica(p).commit().0;
    assert_eq!(release(&mut g, p), commit, "once the hold has ended");
    assert_eq!(hold(&g, p, b), None);
    assert_eq!(yielded(&g, p), 0);
}

#[test]
fn a_source_that_is_not_the_primary_keeps_its_log_for_a_peer_by_the_batches_it_asks_for() {
    let (mut g, _, s, b) = with_a_peer_away(204, |_: &mut Config| {}, 60);
    let head = g.replica(s).head().0;
    let batch = |g: &Group, first: u64| Body::RepairRequest {
        first,
        hash: g.replica(s).hash_at(Lsn(first)).unwrap(),
    };
    // A request for a batch keeps the log after the batch 16 before it.
    let first = head - 30;
    let body = batch(&g, first);
    ask(&mut g, s, b, body);
    assert_eq!(hold(&g, s, b), Some(first - 17));
    // A request for a later batch raises the hold: a peer asks for its
    // batches in order.
    let later = head - 10;
    let body = batch(&g, later);
    ask(&mut g, s, b, body);
    assert_eq!(hold(&g, s, b), Some(later - 17));
    // A request for headers after an earlier position lowers it again.
    ask(&mut g, s, b, Body::HeadersRequest { after: first });
    assert_eq!(hold(&g, s, b), Some(first - 16));
    // The backup keeps its log there, while the group goes on.
    assert_eq!(release(&mut g, s), first - 16);
    g.commit_batches(4);
    g.run(200);
    assert_eq!(release(&mut g, s), first - 16);
    assert_eq!(yielded(&g, s), 0);
}

#[test]
fn a_peer_whose_requests_come_sixteen_request_timeouts_apart_keeps_its_hold_while_each_names_something_new()
 {
    let (mut g, p, _, b) = with_a_peer_away(205, |_: &mut Config| {}, 40);
    let after = g.replica(p).head().0 - 5;
    let need = after - 16;
    // Sixteen request timeouts of 100 ms.
    let apart = 1_600;
    ask(&mut g, p, b, Body::HeadersRequest { after });
    // Five requests, 8 s in all: longer than a hold lasts after one. Each
    // asks after a later position than the one before, as a peer that
    // learns headers does.
    for k in 0..5 {
        g.run(apart);
        assert_eq!(release(&mut g, p), need, "{apart} ms after request {k}");
        let after = after + k + 1;
        ask(&mut g, p, b, Body::HeadersRequest { after });
        assert_eq!(hold(&g, p, b), Some(need));
    }
    // Once they stop, the hold ends 6.4 s after the last.
    g.run((HOLD / MS) as usize);
    let commit = g.replica(p).commit().0;
    assert_eq!(release(&mut g, p), commit);
    assert_eq!(yielded(&g, p), 0);
}

#[test]
fn a_hold_made_by_a_header_request_lies_two_windows_below_what_it_asks_after() {
    let (mut g, p, _, b) = with_a_peer_away(206, |c: &mut Config| c.fetch_window = 4, 40);
    let (start, head) = (g.replica(p).base().0, g.replica(p).head().0);
    ask(&mut g, p, b, Body::HeadersRequest { after: head - 3 });
    assert_eq!(hold(&g, p, b), Some(head - 3 - 8), "two windows of 4 below");
    // Where fewer batches than that come before the position asked after,
    // the hold is at the log's start.
    ask(&mut g, p, b, Body::HeadersRequest { after: start + 2 });
    assert_eq!(hold(&g, p, b), Some(start));
    assert_eq!(release(&mut g, p), start);
}

#[test]
fn a_config_that_lowers_max_batches_boots_with_the_room_derived_and_one_whose_room_is_zero_holds_nothing_for_a_request_for_headers()
 {
    let mut c = Config::new(CLUSTER, 0, 0, 3, 1);
    // Three quarters of the log less a pipeline, or nothing where that
    // cannot hold four windows.
    for (max_batches, pipeline, room) in [
        (1 << 20, 64, 786_368),
        (4_096, 64, 3_008),
        (64, 4, 44),
        (8, 2, 0),
        (10, 64, 0),
        (32, 64, 0),
    ] {
        c.max_batches = max_batches;
        c.pipeline = pipeline;
        assert_eq!(
            c.check(),
            Ok(()),
            "{max_batches} batches, pipeline {pipeline}"
        );
        assert_eq!(
            c.catch_up_room_in_force(),
            room,
            "{max_batches} batches, pipeline {pipeline}"
        );
    }
    // A group whose logs hold 32 batches, with a pipeline of 64, boots and
    // holds nothing for a peer that asks for headers.
    let (mut g, p, _, b) = with_a_peer_away(207, |c: &mut Config| c.max_batches = 32, 10);
    let head = g.replica(p).head().0;
    ask(&mut g, p, b, Body::HeadersRequest { after: head - 4 });
    assert_eq!(hold(&g, p, b), None);
    let commit = g.replica(p).commit().0;
    assert_eq!(release(&mut g, p), commit);
    // Nor does a room set to 0, where the room derived would hold.
    let (mut g, p, _, b) = with_a_peer_away(208, |c: &mut Config| c.catch_up_room = Some(0), 40);
    let head = g.replica(p).head().0;
    ask(&mut g, p, b, Body::HeadersRequest { after: head - 4 });
    assert_eq!(hold(&g, p, b), None);
    let commit = g.replica(p).commit().0;
    assert_eq!(release(&mut g, p), commit);
    assert_eq!(yielded(&g, p), 0);
}

#[test]
fn an_explicit_room_above_max_batches_less_pipeline_is_refused_at_check() {
    let mut c = Config::new(CLUSTER, 0, 0, 3, 1);
    c.max_batches = 64;
    c.pipeline = 4;
    c.catch_up_room = Some(60);
    assert_eq!(c.check(), Ok(()));
    assert_eq!(c.catch_up_room_in_force(), 60);
    c.catch_up_room = Some(61);
    assert!(
        c.check().is_err(),
        "a room the pipeline does not fit beside"
    );
    c.catch_up_room = Some(0);
    assert_eq!(c.check(), Ok(()));
    assert_eq!(c.catch_up_room_in_force(), 0);
    // A room below four windows holds nothing.
    c.catch_up_room = Some(31);
    assert_eq!(c.check(), Ok(()));
    assert_eq!(c.catch_up_room_in_force(), 0);
    // Where the pipeline takes the whole log, only a room of 0 passes.
    c.pipeline = 64;
    c.catch_up_room = Some(1);
    assert!(c.check().is_err());
    c.catch_up_room = Some(0);
    assert_eq!(c.check(), Ok(()));
    // A cap of 0 bytes is refused too.
    c.catch_up_room = None;
    c.catch_up_bytes = 0;
    assert!(c.check().is_err(), "a cap of 0 bytes");
    c.catch_up_bytes = 1;
    assert_eq!(c.check(), Ok(()));
}

#[test]
fn a_prepare_ok_from_before_a_recovery_raises_no_hold() {
    let mut g = Group::new(3, 209);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let j = (p + 1) % 3;
    g.commit_batches(10);
    assert!(g.run_until(1_000, |g| g.settled()));
    // A request for a batch makes a hold for the backup, at the log's start:
    // fewer than 16 batches come before it.
    let start = g.replica(p).base().0;
    let first = g.replica(p).head().0 - 8;
    let hash = g.replica(p).hash_at(Lsn(first)).unwrap();
    ask(&mut g, p, j, Body::RepairRequest { first, hash });
    assert_eq!(hold(&g, p, j), Some(start));
    // Its fresh acknowledgements raise the hold to what it holds.
    g.recording = true;
    g.commit_batches(3);
    assert!(g.run_until(1_000, |g| g.settled()));
    g.recording = false;
    let head = g.replica(p).head().0;
    assert_eq!(hold(&g, p, j), Some(head), "raised by what it acknowledged");
    let old = g
        .sent
        .iter()
        .rev()
        .find(|(from, to, m, _)| {
            *from as usize == j
                && *to as usize == p
                && matches!(m.body, Body::PrepareOk { head: at, .. } if at == head)
        })
        .map(|(_, _, m, _)| m.clone())
        .expect("the backup acknowledged the head");
    // It loses its disk and starts again; its first request lowers the hold
    // to the log's start.
    g.crash(j);
    g.nodes[j].store = Store::default();
    g.start(j);
    assert!(
        g.run_until(2_000, |g| hold(g, p, j) == Some(start)),
        "its request lowered the hold"
    );
    // From then on nothing it sends reaches the primary, but the
    // acknowledgement it sent before it lost its disk, delivered late.
    g.cut(j, p, true);
    g.call(p, |r, now, out| r.receive(now, old, out));
    assert_eq!(
        hold(&g, p, j),
        Some(start),
        "an acknowledgement from before the recovery raised the hold"
    );
}

/// Snapshots sent in chunks of 64 bytes.
fn chunks_of_64(c: &mut Config) {
    c.snapshot_chunk = 64;
}

/// What a peer asks for in [`asks_the_same_again_and_again`].
#[derive(Clone, Copy)]
enum Asks {
    Headers,
    Batch,
    Snapshot,
}

/// A peer asks replica `p` for `asks`, 20 positions below its head, and then
/// for the same every second: it is heard, but it makes no progress. The
/// hold it made keeps the log for a hold timeout after the first request,
/// and then gives way, counted, though the peer asked again just before.
/// The same request makes no hold again, though the log still holds what it
/// names, and the log is released to its commit point.
fn asks_the_same_again_and_again(seed: u64, asks: Asks) {
    let (mut g, p, _, b) = with_a_peer_away(seed, chunks_of_64, 40);
    let at = g.replica(p).head().0 - 20;
    let body = match asks {
        Asks::Headers => Body::HeadersRequest { after: at },
        Asks::Batch => Body::RepairRequest {
            first: at + 1,
            hash: g.replica(p).hash_at(Lsn(at + 1)).unwrap(),
        },
        Asks::Snapshot => {
            g.nodes[p].store.save_snapshot(at, &[0x5a; 2_000]);
            g.call(p, |r, _, _| r.snapshot_saved(Lsn(at)));
            Body::SnapRequest {
                snap_lsn: 0,
                offset: 0,
            }
        }
    };
    ask(&mut g, p, b, body.clone());
    let asked = g.now;
    let need = hold(&g, p, b).expect("a hold");
    while g.now + 1_000 * MS < asked + HOLD {
        g.run(1_000);
        ask(&mut g, p, b, body.clone());
        let since = (g.now - asked) / MS;
        assert_eq!(
            release(&mut g, p),
            need,
            "{since} ms after the first request"
        );
    }
    // A hold timeout after the first request, and just after the peer asked
    // again, the hold gives way, counted, and the log is released past it.
    g.run(((asked + HOLD - g.now) / MS) as usize);
    ask(&mut g, p, b, body.clone());
    g.call(p, |r, now, out| r.release(now, Lsn(need + 1), out));
    g.exchange();
    assert_eq!(hold(&g, p, b), None, "the log is still kept after {need}");
    assert_eq!(g.replica(p).base().0, need + 1);
    assert_eq!(yielded(&g, p), 1);
    // The same request makes no hold again.
    ask(&mut g, p, b, body);
    assert_eq!(hold(&g, p, b), None, "the hold was made again");
    let commit = g.replica(p).commit().0;
    assert_eq!(release(&mut g, p), commit);
    assert_eq!(yielded(&g, p), 1);
}

#[test]
fn a_hold_whose_peer_asks_for_the_same_headers_again_and_again_gives_way_a_hold_timeout_after_it_first_asked()
 {
    asks_the_same_again_and_again(211, Asks::Headers);
}

#[test]
fn a_hold_whose_peer_asks_for_the_same_batch_again_and_again_gives_way_a_hold_timeout_after_it_first_asked()
 {
    asks_the_same_again_and_again(212, Asks::Batch);
}

#[test]
fn a_hold_whose_peer_asks_for_the_same_chunks_of_a_snapshot_again_and_again_gives_way_a_hold_timeout_after_it_first_asked()
 {
    asks_the_same_again_and_again(213, Asks::Snapshot);
}

#[test]
fn a_hold_whose_peer_takes_a_snapshot_a_window_of_chunks_at_a_time_outlasts_the_hold_timeout() {
    let (mut g, p, _, b) = with_a_peer_away(214, chunks_of_64, 40);
    let at = g.replica(p).head().0 - 20;
    g.nodes[p].store.save_snapshot(at, &[0x5a; 2_000]);
    g.call(p, |r, _, _| r.snapshot_saved(Lsn(at)));
    // A request asks for a window of four chunks.
    let window = |k: u64| Body::SnapRequest {
        snap_lsn: at,
        offset: k * 4 * 64,
    };
    ask(&mut g, p, b, window(0));
    assert_eq!(hold(&g, p, b), Some(at), "at the snapshot's base");
    // Five requests 1.6 s apart, 8 s in all, each for the window after the
    // one the request before asked for.
    for k in 1..=5 {
        g.run(1_600);
        assert_eq!(release(&mut g, p), at, "before request {k}");
        ask(&mut g, p, b, window(k));
        assert_eq!(hold(&g, p, b), Some(at));
    }
    assert_eq!(yielded(&g, p), 0);
}

/// Logs of 8 batches with a pipeline of 2, as the log-limit tests have
/// them: the room for a peer, three quarters of 8 less 2, is below four
/// windows of 8, so it is 0. Snapshots go in chunks of 16 bytes, four to a
/// request, and the log is released two batches at a time.
fn eight_and_two(c: &mut Config) {
    c.max_batches = 8;
    c.pipeline = 2;
    c.release_step = 2;
    c.snapshot_chunk = 16;
}

/// Has each replica in `set` save a snapshot of `len` bytes at `lsn`, tell
/// its replica, and release its log behind it as far as it then may.
fn snapshot_and_release(g: &mut Group, set: &[usize], lsn: u64, len: usize) {
    for &i in set {
        g.nodes[i].store.save_snapshot(lsn, &vec![0x5a; len]);
        g.call(i, |r, now, out| {
            r.snapshot_saved(Lsn(lsn));
            r.release(now, Lsn(lsn), out);
        });
    }
    g.exchange();
}

#[test]
fn where_the_room_for_a_peer_is_zero_a_snapshot_it_asks_for_is_kept_while_a_pipeline_fits_and_its_transfer_completes()
 {
    let (mut g, p, s, b) = with_a_peer_away(210, eight_and_two, 2);
    assert_eq!(
        g.config(p).catch_up_room_in_force(),
        0,
        "8 batches, a pipeline of 2"
    );
    // The replicas that are up save a snapshot at their head, of 4,000
    // bytes, which takes some 60 requests, and release their logs behind
    // it: the peer that comes back can only take a snapshot.
    let at = g.replica(p).head().0;
    for i in [p, s] {
        g.nodes[i].store.save_snapshot(at, &[0x5a; 4_000]);
        g.call(i, |r, _, _| r.snapshot_saved(Lsn(at)));
        for _ in 0..16 {
            if release(&mut g, i) == at {
                break;
            }
        }
        assert_eq!(g.replica(i).base().0, at);
    }
    g.start(b);
    // The peer asks for the snapshot, and the replica it asks keeps its log
    // after the snapshot's base for it, though the room for a peer is 0.
    let kept = |g: &Group| [p, s].iter().any(|&i| hold(g, i, b) == Some(at));
    assert!(
        g.run_until(5_000, kept),
        "no replica keeps its log for the peer's snapshot"
    );
    // While it takes it, three commands are committed, fewer than the log
    // has room for beside a pipeline, and after each the replicas that are
    // up save a newer snapshot and release their logs behind it.
    for _ in 0..3 {
        g.commit_batches(1);
        let head = g.replica(p).head().0;
        snapshot_and_release(&mut g, &[p, s], head, 4_000);
    }
    // The replica it takes the snapshot from keeps its log after the
    // snapshot's base for it, so the snapshot is not outrun: it is the one
    // installed.
    let mut caught_up = false;
    for _ in 0..20_000 {
        let head = g.replica(p).head().0;
        for i in [p, s] {
            g.call(i, |r, now, out| r.release(now, Lsn(head), out));
        }
        g.step();
        if g.settled() {
            caught_up = true;
            break;
        }
    }
    assert!(
        caught_up,
        "the peer did not catch up; it installed {:?}",
        g.nodes[b].installed
    );
    assert_eq!(
        g.nodes[b].installed.first(),
        Some(&Lsn(at)),
        "the first snapshot was outrun: it installed {:?}",
        g.nodes[b].installed
    );
}

/// Has replica `i` save a snapshot at `lsn`, its head, and release its log
/// up to it.
fn release_to(g: &mut Group, i: usize, lsn: u64) {
    snapshot_and_release(g, &[i], lsn, 1_000);
    for _ in 0..16 {
        if g.replica(i).base().0 == lsn {
            break;
        }
        g.call(i, |r, now, out| r.release(now, Lsn(lsn), out));
        g.exchange();
    }
    assert_eq!(g.replica(i).base().0, lsn);
}

#[test]
fn where_the_room_for_a_peer_is_zero_a_later_request_of_a_fetch_window_releases_no_batch_whose_answer_was_lost()
 {
    let (mut g, p, _, b) = with_a_peer_away(215, eight_and_two, 2);
    // The primary's log starts at a snapshot, and three batches follow it.
    let at = g.replica(p).head().0;
    release_to(&mut g, p, at);
    g.commit_batches(3);
    assert_eq!(g.replica(p).head().0, at + 3);
    // The peer asks for the snapshot, and then for the batches after it, a
    // window at a time: the answer to the first is lost, and a later
    // request of the same window comes.
    ask(
        &mut g,
        p,
        b,
        Body::SnapRequest {
            snap_lsn: 0,
            offset: 0,
        },
    );
    let asked = g.now;
    assert_eq!(hold(&g, p, b), Some(at));
    for first in [at + 1, at + 3] {
        let hash = g.replica(p).hash_at(Lsn(first)).unwrap();
        ask(&mut g, p, b, Body::RepairRequest { first, hash });
    }
    // Within an election timeout of its request for the snapshot, the log
    // is not released past the snapshot: the peer still needs the first
    // batch after it.
    let window = g.config(p).election_timeout;
    while g.now + MS < asked + window {
        let since = (g.now - asked) / MS;
        assert_eq!(
            release(&mut g, p),
            at,
            "{since} ms after the request for the snapshot, a batch the peer still needs was released"
        );
        assert_eq!(hold(&g, p, b), Some(at), "{since} ms after it");
        g.run(100);
    }
    // After it, the log is released, as it was before there was a room.
    g.run(((asked + window).saturating_sub(g.now) / MS) as usize + 1);
    assert!(
        release(&mut g, p) > at,
        "the log is kept past an election timeout"
    );
}

#[test]
fn where_the_room_for_a_peer_is_zero_a_hold_passed_over_while_the_log_is_full_is_kept_again_once_it_has_room()
 {
    let (mut g, p, _, b) = with_a_peer_away(216, eight_and_two, 2);
    // The primary's log starts at a snapshot, two batches follow it, and a
    // newer snapshot is saved at the second.
    let start = g.replica(p).head().0;
    release_to(&mut g, p, start);
    g.commit_batches(2);
    let at = start + 2;
    assert_eq!(g.replica(p).head().0, at);
    g.nodes[p].store.save_snapshot(at, &[0x5a; 1_000]);
    g.call(p, |r, _, _| r.snapshot_saved(Lsn(at)));
    // The peer asks for it, and the log is kept after it.
    ask(
        &mut g,
        p,
        b,
        Body::SnapRequest {
            snap_lsn: 0,
            offset: 0,
        },
    );
    let window = g.now + g.config(p).election_timeout;
    assert_eq!(hold(&g, p, b), Some(at));
    // Four more batches fill the log: six, beside a pipeline of two, leave
    // no room in eight. The release passes the hold over, and releases the
    // two batches before it.
    g.commit_batches(4);
    assert_eq!(g.replica(p).head().0, at + 4);
    assert_eq!(g.batches(p).len(), 6, "the log is full");
    assert!(g.now < window, "the test ran past the election timeout");
    assert_eq!(release(&mut g, p), at);
    // The log has room again, and the hold is kept again, though the peer
    // has asked for nothing new.
    assert_eq!(hold(&g, p, b), Some(at), "the hold did not come back");
    assert_eq!(release(&mut g, p), at, "the log was released past the hold");
    assert!(g.now < window, "the test ran past the election timeout");
}

/// Asks replica `i` to release its log as far as `lsn` only, as a release
/// up to its snapshot does, and returns where its log then starts.
fn release_up_to(g: &mut Group, i: usize, lsn: u64) -> u64 {
    g.call(i, |r, now, out| r.release(now, Lsn(lsn), out));
    g.exchange();
    g.replica(i).base().0
}

#[test]
fn where_the_room_for_a_peer_is_zero_a_request_for_a_snapshot_more_than_an_election_timeout_after_the_last_keeps_the_log_again()
 {
    let (mut g, p, _, b) = with_a_peer_away(217, eight_and_two, 2);
    // The primary's log starts at a snapshot of 1,000 bytes, and three
    // batches follow it.
    let at = g.replica(p).head().0;
    release_to(&mut g, p, at);
    g.commit_batches(3);
    assert_eq!(g.replica(p).head().0, at + 3);
    let chunks = |offset: u64| Body::SnapRequest {
        snap_lsn: 0,
        offset,
    };
    // The peer asks for the snapshot's first two windows of 64 bytes.
    ask(&mut g, p, b, chunks(0));
    ask(&mut g, p, b, chunks(64));
    let moved = g.now;
    let timeout = g.config(p).election_timeout;
    // Twice it asks for nothing for longer than an election timeout, and
    // a release up to the snapshot passes the hold over. Then it asks
    // again: for the second window again, and then from the start.
    for (case, offset) in [("the same window", 64), ("the snapshot from the start", 0)] {
        g.run((timeout / MS) as usize + 100);
        assert_eq!(release_up_to(&mut g, p, at), at);
        ask(&mut g, p, b, chunks(offset));
        let asked = g.now;
        // For an election timeout, the log is not released past the
        // snapshot.
        while g.now + MS < asked + timeout {
            let since = (g.now - asked) / MS;
            assert_eq!(
                release(&mut g, p),
                at,
                "{since} ms after the peer asked for {case} after an election timeout, the log was released past the snapshot"
            );
            g.run(100);
        }
    }
    // More than an election timeout after its last request for the
    // snapshot, a request for the batch after it keeps nothing, and the
    // log is released past the snapshot.
    g.run((timeout / MS) as usize + 100);
    let first = at + 1;
    let hash = g.replica(p).hash_at(Lsn(first)).unwrap();
    ask(&mut g, p, b, Body::RepairRequest { first, hash });
    assert!(
        release(&mut g, p) > at,
        "a request for a batch kept the log an election timeout after the last request for the snapshot"
    );
    assert!(g.now < moved + HOLD, "the test ran past the hold timeout");
    assert_eq!(yielded(&g, p), 0, "a hold passed over was counted");
}

#[test]
fn where_the_room_for_a_peer_is_zero_a_peer_that_asks_for_a_snapshot_from_the_start_again_and_again_has_its_hold_give_way_a_hold_timeout_after_it_first_asked()
 {
    let (mut g, p, _, b) = with_a_peer_away(218, eight_and_two, 2);
    let at = g.replica(p).head().0;
    release_to(&mut g, p, at);
    g.commit_batches(3);
    let from_the_start = || Body::SnapRequest {
        snap_lsn: 0,
        offset: 0,
    };
    ask(&mut g, p, b, from_the_start());
    let first = g.now;
    assert_eq!(release(&mut g, p), at);
    // Each second, more than an election timeout after it last asked, it
    // asks from the start again. A release while it has not passes the
    // hold over, and each request keeps the log again, though it names
    // nothing new.
    let mut k = 1;
    while g.now + 1_100 * MS < first + HOLD {
        g.run(1_000);
        assert_eq!(release_up_to(&mut g, p, at), at);
        ask(&mut g, p, b, from_the_start());
        k += 1;
        assert_eq!(
            release(&mut g, p),
            at,
            "after request {k}, the log was released past the snapshot"
        );
    }
    assert!(k > 4, "the peer asked {k} times");
    // A hold timeout after its first request, the hold gives way at the
    // release that follows its next one, counted: across each election
    // timeout it was passed over, it went on waiting for something new.
    g.run(((first + HOLD).saturating_sub(g.now) / MS) as usize + 1);
    ask(&mut g, p, b, from_the_start());
    assert!(
        release(&mut g, p) > at,
        "a hold timeout after the peer first asked, the log is kept for it though it asked for nothing new"
    );
    assert_eq!(yielded(&g, p), 1);
}

/// Has replica `p` save a snapshot at its head, and peer `b`, whose hold
/// lies below where the log now starts, ask for it. Checks that the log is
/// kept after the newer snapshot.
fn the_newer_snapshot_is_kept(g: &mut Group, p: usize, b: usize) {
    let newer = g.replica(p).head().0;
    g.nodes[p].store.save_snapshot(newer, &[0x5a; 1_000]);
    g.call(p, |r, _, _| r.snapshot_saved(Lsn(newer)));
    ask(
        g,
        p,
        b,
        Body::SnapRequest {
            snap_lsn: 0,
            offset: 0,
        },
    );
    let window = g.now + g.config(p).election_timeout;
    assert_eq!(
        hold(g, p, b),
        Some(newer),
        "the hold is not after the newer snapshot"
    );
    g.commit_batches(1);
    for _ in 0..4 {
        release(g, p);
    }
    assert_eq!(
        g.replica(p).base().0,
        newer,
        "the newer snapshot was outrun"
    );
    assert!(g.now < window, "the test ran past the election timeout");
}

#[test]
fn where_the_room_for_a_peer_is_zero_a_request_for_a_newer_snapshot_after_a_release_passed_the_hold_over_and_past_it_keeps_the_log_after_the_newer_one()
 {
    // While the log is full. The primary's log starts at a snapshot, two
    // batches follow it, and a newer snapshot is saved at the second, which
    // the peer asks for.
    let (mut g, p, s, b) = with_a_peer_away(219, eight_and_two, 2);
    let start = g.replica(p).head().0;
    release_to(&mut g, p, start);
    g.commit_batches(2);
    let at = start + 2;
    g.nodes[p].store.save_snapshot(at, &[0x5a; 1_000]);
    g.call(p, |r, _, _| r.snapshot_saved(Lsn(at)));
    ask(
        &mut g,
        p,
        b,
        Body::SnapRequest {
            snap_lsn: 0,
            offset: 0,
        },
    );
    let window = g.now + g.config(p).election_timeout;
    // Four batches fill the log, and a release passes the hold over up to
    // it; two more fill it again, and the next release passes it over and
    // past it. The backup that is up releases its own log up to the
    // snapshot, which no peer asked it for, so that it has room for them.
    g.commit_batches(4);
    assert_eq!(release(&mut g, p), at);
    release_to(&mut g, s, at);
    g.commit_batches(2);
    assert_eq!(g.batches(p).len(), 6, "the log is full");
    assert!(release(&mut g, p) > at);
    assert!(g.now < window, "the test ran past the election timeout");
    the_newer_snapshot_is_kept(&mut g, p, b);
    assert_eq!(yielded(&g, p), 0, "a hold passed over was counted");
}

#[test]
fn where_the_room_for_a_peer_is_zero_a_request_for_a_newer_snapshot_after_a_lapse_in_which_a_release_passed_the_hold_over_and_past_it_keeps_the_log_after_the_newer_one()
 {
    // More than an election timeout after the peer asked. Three batches
    // follow the snapshot it asked for, and a release passes the hold over
    // and past it.
    let (mut g, p, _, b) = with_a_peer_away(220, eight_and_two, 2);
    let at = g.replica(p).head().0;
    release_to(&mut g, p, at);
    g.commit_batches(3);
    ask(
        &mut g,
        p,
        b,
        Body::SnapRequest {
            snap_lsn: 0,
            offset: 0,
        },
    );
    let timeout = g.config(p).election_timeout;
    g.run((timeout / MS) as usize + 100);
    assert!(release(&mut g, p) > at);
    the_newer_snapshot_is_kept(&mut g, p, b);
    assert_eq!(yielded(&g, p), 0, "a hold passed over was counted");
}

/// A primary whose log starts at a snapshot of 1,000 bytes with three
/// batches after it, where the room for a peer is 0, and whose stopped
/// backup has asked for the snapshot and then for nothing for longer than an
/// election timeout. Returns the group, the primary, the backup, the
/// snapshot's position and when the backup asked for it.
fn a_lapse(seed: u64) -> (Group, usize, usize, u64, u64) {
    let (mut g, p, _, b) = with_a_peer_away(seed, eight_and_two, 2);
    let at = g.replica(p).head().0;
    release_to(&mut g, p, at);
    g.commit_batches(3);
    ask(
        &mut g,
        p,
        b,
        Body::SnapRequest {
            snap_lsn: 0,
            offset: 0,
        },
    );
    let asked = g.now;
    assert_eq!(hold(&g, p, b), Some(at));
    let timeout = g.config(p).election_timeout;
    g.run((timeout / MS) as usize + 100);
    (g, p, b, at, asked)
}

/// Has peer `b` ask replica `p` for the headers after `at` and then for the
/// three batches after it, one a second: each names something new.
fn headers_and_batches(g: &mut Group, p: usize, b: usize, at: u64) {
    ask(g, p, b, Body::HeadersRequest { after: at });
    for first in at + 1..=at + 3 {
        g.run(1_000);
        let hash = g.replica(p).hash_at(Lsn(first)).unwrap();
        ask(g, p, b, Body::RepairRequest { first, hash });
    }
}

#[test]
fn where_the_room_for_a_peer_is_zero_requests_for_headers_and_batches_after_a_lapse_do_not_keep_a_hold_from_ending_when_its_peer_falls_silent()
 {
    let (mut g, p, b, at, asked) = a_lapse(227);
    headers_and_batches(&mut g, p, b, at);
    assert!(g.now < asked + HOLD, "the test ran past the hold timeout");
    // A hold timeout after the request for the snapshot, the last that kept
    // the log, a release that goes no further than the snapshot ends the
    // hold, uncounted: the peer has fallen silent.
    g.run(((asked + HOLD - g.now) / MS) as usize + 1);
    assert_eq!(release_up_to(&mut g, p, at), at);
    assert_eq!(
        hold(&g, p, b),
        None,
        "a request for headers or a batch after the lapse kept the hold from ending"
    );
    assert_eq!(yielded(&g, p), 0);
}

#[test]
fn where_the_room_for_a_peer_is_zero_requests_for_headers_and_batches_after_a_lapse_do_not_put_off_a_give_way_for_want_of_progress()
 {
    let (mut g, p, b, at, asked) = a_lapse(228);
    headers_and_batches(&mut g, p, b, at);
    // Just before a hold timeout after its request for the snapshot, the
    // peer asks for the same again, which keeps the log for an election
    // timeout but is not progress.
    g.run(((asked + HOLD - 300 * MS - g.now) / MS) as usize);
    ask(
        &mut g,
        p,
        b,
        Body::SnapRequest {
            snap_lsn: 0,
            offset: 0,
        },
    );
    assert_eq!(hold(&g, p, b), Some(at));
    // A hold timeout after the request for the snapshot, the last progress,
    // the hold gives way, counted, and the log is released past it.
    g.run(((asked + HOLD - g.now) / MS) as usize + 1);
    assert!(
        release(&mut g, p) > at,
        "requests for headers and batches after the lapse put off the give-way"
    );
    assert_eq!(yielded(&g, p), 1);
}

#[test]
fn where_the_room_for_a_peer_is_zero_a_hold_that_a_release_passed_over_and_past_is_no_longer_listed()
 {
    let (mut g, p, b, at, _) = a_lapse(229);
    assert!(release(&mut g, p) > at);
    assert_eq!(
        hold(&g, p, b),
        None,
        "a hold below where the log starts is listed"
    );
    assert_eq!(yielded(&g, p), 0);
}

/// Whether replica `i` has a read of a snapshot given and not yet carried
/// out.
fn reads_a_snapshot(g: &Group, i: usize) -> bool {
    g.nodes[i]
        .store
        .pending
        .iter()
        .any(|op| matches!(op, DiskOp::SnapRead { .. }))
}

/// Peer `b` asks replica `p` for its snapshot at `at`, of `len` bytes, a
/// window of `window` bytes at a time, and the replica reads each window
/// for it. Then, as the peer does while it installs the snapshot, it asks
/// at the snapshot's length, and again every `every` milliseconds: the
/// replica reads nothing for those, and keeps its log after the snapshot's
/// base until a hold timeout after the first of them. They name nothing
/// new, as an install moves no request on: then the hold gives way,
/// counted, though the peer asked again just before, and the log is
/// released past the base.
fn installs_for_longer_than_a_hold_timeout(
    g: &mut Group,
    p: usize,
    b: usize,
    at: u64,
    len: u64,
    window: u64,
    every: usize,
) {
    let from = |offset: u64| Body::SnapRequest {
        snap_lsn: at,
        offset,
    };
    let mut offset = 0;
    while offset < len {
        ask(g, p, b, from(offset));
        assert!(reads_a_snapshot(g, p));
        g.exchange();
        offset += window;
    }
    assert_eq!(hold(g, p, b), Some(at));
    ask(g, p, b, from(len));
    assert!(
        !reads_a_snapshot(g, p),
        "it read for a request at the length"
    );
    let first = g.now;
    while g.now + (every as u64 + 100) * MS < first + HOLD {
        g.run(every);
        ask(g, p, b, from(len));
        assert!(
            !reads_a_snapshot(g, p),
            "it read for a request at the length"
        );
        let since = (g.now - first) / MS;
        assert_eq!(
            release(g, p),
            at,
            "{since} ms after the first request at the length, the log was released past the snapshot"
        );
        assert_eq!(hold(g, p, b), Some(at));
    }
    g.run(((first + HOLD - g.now) / MS) as usize + 1);
    ask(g, p, b, from(len));
    assert!(
        release(g, p) > at,
        "requests at the snapshot's length kept the log past a hold timeout after the first"
    );
    assert_eq!(hold(g, p, b), None);
    assert_eq!(yielded(g, p), 1);
}

#[test]
fn requests_at_a_snapshots_length_while_its_peer_installs_read_nothing_and_keep_the_hold_until_a_hold_timeout_after_the_first()
 {
    let (mut g, p, _, b) = with_a_peer_away(222, chunks_of_64, 40);
    let at = g.replica(p).head().0 - 20;
    g.nodes[p].store.save_snapshot(at, &[0x5a; 2_000]);
    g.call(p, |r, _, _| r.snapshot_saved(Lsn(at)));
    // Windows of four chunks of 64 bytes; requests at the length once a
    // second.
    installs_for_longer_than_a_hold_timeout(&mut g, p, b, at, 2_000, 4 * 64, 1_000);
}

#[test]
fn where_the_room_for_a_peer_is_zero_requests_at_a_snapshots_length_while_its_peer_installs_keep_the_log_until_a_hold_timeout_after_the_first()
 {
    let (mut g, p, _, b) = with_a_peer_away(231, eight_and_two, 2);
    assert_eq!(g.config(p).catch_up_room_in_force(), 0);
    // The primary's log starts at a snapshot of 1,000 bytes, and three
    // batches follow it.
    let at = g.replica(p).head().0;
    release_to(&mut g, p, at);
    g.commit_batches(3);
    // Windows of four chunks of 16 bytes; requests at the length every
    // 400 ms, within an election timeout of the last, so the log is kept
    // while a pipeline fits until the hold gives way.
    installs_for_longer_than_a_hold_timeout(&mut g, p, b, at, 1_000, 4 * 16, 400);
}

#[test]
fn where_the_room_for_a_peer_is_zero_a_peer_whose_requests_for_its_snapshot_move_on_keeps_the_log_after_its_base_past_a_hold_timeout()
 {
    let (mut g, p, _, b) = with_a_peer_away(230, eight_and_two, 2);
    assert_eq!(g.config(p).catch_up_room_in_force(), 0);
    // The primary's log starts at a snapshot of 1,000 bytes, and three
    // batches follow it.
    let at = g.replica(p).head().0;
    release_to(&mut g, p, at);
    g.commit_batches(3);
    // Every 400 ms, within an election timeout of the last, the peer asks
    // for the snapshot a chunk of 16 bytes further on, for two hold
    // timeouts: each request names bytes not asked for before, and the log
    // is kept after the snapshot's base all along.
    let start = g.now;
    let mut k = 0;
    while g.now < start + 2 * HOLD {
        let body = Body::SnapRequest {
            snap_lsn: at,
            offset: k * 16,
        };
        ask(&mut g, p, b, body);
        k += 1;
        let since = (g.now - start) / MS;
        assert_eq!(
            release(&mut g, p),
            at,
            "{since} ms after the first request, the log was released past the snapshot"
        );
        assert_eq!(hold(&g, p, b), Some(at));
        g.run(400);
    }
    assert!(k * 16 < 1_000, "the requests reached the snapshot's end");
    assert_eq!(yielded(&g, p), 0);
}

/// How many of the messages recorded replica `from` sent replica `to` that
/// `what` picks.
fn sent(g: &Group, from: usize, to: usize, what: impl Fn(&Body) -> bool) -> usize {
    g.sent
        .iter()
        .filter(|(f, t, m, _)| *f as usize == from && *t as usize == to && what(&m.body))
        .count()
}

/// A request for a snapshot.
fn snapshot_request(body: &Body) -> bool {
    matches!(body, Body::SnapRequest { .. })
}

/// A request for a batch.
fn batch_request(body: &Body) -> bool {
    matches!(body, Body::RepairRequest { .. })
}

/// An answer to a request for a batch that the sender does not hold it.
fn released(body: &Body) -> bool {
    matches!(body, Body::Repair { frame: None, .. })
}

/// A pipeline of 4, so that a replica keeps the last 72 batches it appended
/// for peers that ask for them beside its log.
fn pipeline_of_four(c: &mut Config) {
    c.pipeline = 4;
}

/// A group of three with a pipeline of 4, a backup stopped while 100
/// batches were committed, and the other backup's log released behind a
/// snapshot at its head: it keeps the last 72 of them for peers, and not the
/// first. The primary keeps its whole log. The stopped backup starts again,
/// every message recorded, and runs until it has asked its source, the
/// primary, for the batches it lacks. Returns the group, the primary, the
/// backup that stayed up and the one that came back.
fn back_behind_a_released_peer(seed: u64) -> (Group, usize, usize, usize) {
    let (mut g, p, s, b) = with_a_peer_away(seed, pipeline_of_four, 100);
    let head = g.replica(p).head().0;
    release_to(&mut g, s, head);
    g.recording = true;
    g.start(b);
    assert!(
        g.run_until(2_000, |g| sent(g, b, p, batch_request) > 0),
        "the backup did not ask its source for a batch"
    );
    (g, p, s, b)
}

#[test]
fn a_released_from_a_peer_that_is_not_the_source_starts_no_snapshot() {
    let (mut g, p, s, b) = back_behind_a_released_peer(221);
    // The primary's answers to the backup are lost. A request timeout
    // later, each request goes to the other backup, which has released what
    // it asks for.
    g.blocked[p][b] = true;
    assert!(
        g.run_until(1_000, |g| sent(g, s, b, released) > 0),
        "the other backup did not answer that it released the batch"
    );
    // The backup sends the request to its source again at once.
    let before = sent(&g, b, p, batch_request);
    g.exchange();
    assert!(
        sent(&g, b, p, batch_request) > before,
        "a released from a peer that is not the source was not sent on to the source at once"
    );
    g.run(200);
    assert_eq!(
        sent(&g, b, s, snapshot_request),
        0,
        "a released from a peer that is not the source started a snapshot"
    );
    // The link comes back within an election timeout, and the backup
    // catches up from its source with no snapshot.
    g.blocked[p][b] = false;
    assert!(
        g.run_until(5_000, |g| g.settled()),
        "the backup did not catch up"
    );
    assert!(g.nodes[b].installed.is_empty(), "it installed a snapshot");
    assert_eq!(sent(&g, b, s, snapshot_request), 0);
    assert_eq!(g.replica(b).counters().transfers_restarted, 0);
}

#[test]
fn a_released_from_another_peer_starts_its_snapshot_once_the_source_has_been_silent_for_the_hold_timeout()
 {
    let (mut g, p, s, b) = back_behind_a_released_peer(223);
    // The primary's messages to the backup are lost for longer than a hold
    // timeout: the backup's source falls silent toward it.
    g.blocked[p][b] = true;
    let cut = g.now;
    g.run(((HOLD - 200 * MS) / MS) as usize);
    assert!(sent(&g, s, b, released) > 0);
    assert_eq!(
        sent(&g, b, s, snapshot_request),
        0,
        "within a hold timeout of its source's last answer, a released from another peer started a snapshot"
    );
    assert!(
        g.run_until(1_000, |g| sent(g, b, s, snapshot_request) > 0),
        "a hold timeout after its source's last answer, a released from another peer started no snapshot"
    );
    assert!(g.now >= cut + HOLD - 200 * MS);
    // The link comes back, and the backup catches up through the other
    // backup's snapshot.
    g.blocked[p][b] = false;
    assert!(
        g.run_until(10_000, |g| g.settled()),
        "the backup did not catch up"
    );
    assert_eq!(g.nodes[b].installed.len(), 1);
}

#[test]
fn a_released_from_another_peer_starts_its_snapshot_when_the_source_answers_without_the_batch() {
    let (mut g, p, s, b) = back_behind_a_released_peer(231);
    // The primary cannot serve the earliest uncached batches from disk, so it
    // keeps answering without a frame while its base stays below them. Hold
    // any snapshot install on the primary so its base does not advance first.
    g.nodes[p].store.batches.retain(|&first, _| first > 20);
    g.nodes[p].store.install_waits = true;
    assert!(
        g.run_until(2_000, |g| sent(g, p, b, released) > 0
            && sent(g, s, b, released) > 0),
        "expected empty repair answers from both the source and the released peer"
    );
    assert!(
        g.run_until(((2 * HOLD) / MS) as usize, |g| sent(
            g,
            b,
            s,
            snapshot_request
        ) > 0),
        "empty repair answers from the source must not keep delaying snapshot fallback past the hold timeout"
    );
    assert!(
        sent(&g, p, b, released) > 1,
        "expected repeated empty repair answers from the source before fallback"
    );
    g.nodes[p].store.install_waits = false;
    assert!(
        g.run_until(10_000, |g| g.settled()),
        "the group did not settle after snapshot fallback"
    );
    assert!(!g.nodes[b].installed.is_empty());
}

#[test]
fn a_source_keeps_its_log_for_a_backup_that_installs_until_a_hold_timeout_after_it_asked_at_the_snapshots_length_and_then_gives_way_counted()
 {
    let (mut g, p, s, b) = with_a_peer_away(224, chunks_of_64, 20);
    // The replicas that are up save a snapshot at their head and release
    // their logs behind it: the backup that comes back can only take a
    // snapshot. Its store's install takes longer than a hold timeout.
    let at = g.replica(p).head().0;
    for i in [p, s] {
        release_to(&mut g, i, at);
    }
    g.nodes[b].store.install_waits = true;
    g.start(b);
    let installing = |g: &Group| {
        g.nodes[b]
            .store
            .pending
            .iter()
            .any(|op| matches!(op, DiskOp::SnapInstall { .. }))
    };
    assert!(
        g.run_until(5_000, installing),
        "the backup did not come to install a snapshot"
    );
    let source = [p, s]
        .into_iter()
        .find(|&i| hold(&g, i, b) == Some(at))
        .expect("a replica keeps its log after the snapshot for the backup");
    // A batch is committed each second, and the replicas that are up each
    // save a snapshot at their head and release their logs behind it. The
    // backup asks its source at the snapshot's length each request timeout
    // from the time its install begins: the source keeps its log after the
    // snapshot for a hold timeout after the first of those requests.
    let start = g.now;
    let step = |g: &mut Group| {
        g.run(1_000);
        g.commit_batches(1);
        let head = g.replica(p).head().0;
        snapshot_and_release(g, &[p, s], head, 1_000);
    };
    while g.now + 1_500 * MS < start + HOLD {
        step(&mut g);
        let since = (g.now - start) / MS;
        assert_eq!(
            g.replica(source).base().0,
            at,
            "{since} ms into the install, the source released its log past the snapshot"
        );
        assert_eq!(hold(&g, source, b), Some(at));
    }
    // Those requests name nothing new, as an install moves no request on:
    // a hold timeout after the first, the hold gives way, counted, though
    // the backup still asks, and the source releases its log past the
    // snapshot.
    while g.now < start + HOLD + 1_500 * MS {
        step(&mut g);
    }
    assert!(
        g.replica(source).base().0 > at,
        "the source kept its log for an install a hold timeout after its first request at the snapshot's length"
    );
    assert_eq!(hold(&g, source, b), None);
    assert_eq!(yielded(&g, source), 1);
    // The install completes. What follows the snapshot is released, and
    // the backup catches up through a newer snapshot.
    g.nodes[b].store.install_waits = false;
    assert!(
        g.run_until(20_000, |g| g.settled()),
        "the backup did not catch up"
    );
    let installed = &g.nodes[b].installed;
    assert_eq!(installed.first(), Some(&Lsn(at)), "installed {installed:?}");
    assert!(installed.len() >= 2, "installed {installed:?}");
}

#[test]
fn a_backup_whose_own_log_is_full_keeps_asking_and_its_hold_gives_way_counted_a_hold_timeout_after_it_last_asked_for_something_new()
 {
    // Logs of at most 64 batches, with a room of 20 for a peer. A backup
    // stops with some 40 batches in its log; the others release theirs up
    // to its head, and 30 more are committed.
    let mut g = Group::tuned(3, 225, room_of_twenty);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let (b, s) = ((p + 1) % 3, (p + 2) % 3);
    g.commit_batches(40);
    g.run(200);
    let stopped = g.replica(b).head().0;
    g.crash(b);
    for i in [p, s] {
        assert_eq!(release_up_to(&mut g, i, stopped), stopped);
    }
    g.commit_batches(30);
    let head = g.replica(p).head().0;
    // It starts again and fetches from the primary until its own log is
    // full, short of the primary's head.
    g.recording = true;
    g.start(b);
    assert!(
        g.run_until(5_000, |g| g.batches(b).len() == 64),
        "the backup's log did not fill"
    );
    g.run(50);
    let full = g.now;
    let held = g.replica(b).head().0;
    assert!(held < head, "the backup reached the primary's head");
    let anomalies = g.replica(b).counters().anomalies;
    let renewal = |body: &Body| matches!(body, Body::HeadersRequest { after } if *after == held);
    let renewed = sent(&g, b, p, renewal);
    // For a hold timeout after it last asked for something new, the
    // primary keeps its log after what the backup holds, and the backup
    // keeps asking for the headers after the last batch it holds.
    while g.now + 1_500 * MS < full + HOLD {
        g.run(1_000);
        let since = (g.now - full) / MS;
        assert!(
            release(&mut g, p) <= held,
            "{since} ms after the backup's log filled, the primary released what it lacks"
        );
    }
    assert!(
        sent(&g, b, p, renewal) >= renewed + 10,
        "the backup whose log is full did not keep asking"
    );
    // Its requests name nothing new: a hold timeout after its last request
    // that did, the hold gives way, counted, though it is still heard.
    g.run(((full + HOLD + 500 * MS - g.now) / MS) as usize);
    assert!(
        release(&mut g, p) > held,
        "the hold outlasted a hold timeout without progress"
    );
    assert_eq!(yielded(&g, p), 1);
    assert_eq!(g.replica(b).head().0, held);
    assert_eq!(g.batches(b).len(), 64);
    assert_eq!(g.replica(b).counters().anomalies, anomalies);
}

#[test]
fn a_catch_up_whose_chunks_are_dropped_at_a_full_queue_keeps_its_hold_and_loses_no_round() {
    let (mut g, p, s, b) = with_a_peer_away(226, chunks_of_64, 20);
    let at = g.replica(p).head().0;
    for i in [p, s] {
        release_to(&mut g, i, at);
    }
    // The backup comes back, and the first three chunks sent to it are lost
    // on their way.
    g.start(b);
    g.drop_chunks = 3;
    let kept = |g: &Group| [p, s].iter().any(|&i| hold(g, i, b) == Some(at));
    assert!(
        g.run_until(5_000, kept),
        "no replica keeps its log for the backup's snapshot"
    );
    // While it takes the snapshot, three batches are committed, and after
    // each the replicas that are up save a snapshot at their head and
    // release their logs behind it.
    for _ in 0..3 {
        g.commit_batches(1);
        let head = g.replica(p).head().0;
        snapshot_and_release(&mut g, &[p, s], head, 1_000);
    }
    assert!(
        g.run_until(10_000, |g| g.settled()),
        "the backup did not catch up"
    );
    assert_eq!(g.drop_chunks, 0, "fewer than three chunks were sent");
    assert_eq!(
        g.nodes[b].installed,
        vec![Lsn(at)],
        "the snapshot was outrun"
    );
    assert_eq!(g.replica(b).counters().transfers_restarted, 0);
    for i in [p, s] {
        assert_eq!(yielded(&g, i), 0);
    }
}
