//! Nothing on the way of a batch or a read through a healthy group waits for
//! a timer. With time standing still, so that no replica's tick is ever
//! called, a batch the primary takes is written, sent, acknowledged and
//! committed on the messages and the disk reports alone, and a read is
//! answered, under the quorum read barrier and under leases (DX0587).

mod support;

use support::Group;
use zero_rs_cluster::{Config, QueryMode};

/// A change to every replica's configuration.
type Tune = fn(&mut Config);

fn leases(c: &mut Config) {
    c.query_mode = QueryMode::Lease;
}

fn quorum(_: &mut Config) {}

/// Exchanges messages and disk reports while time stands still, until
/// `done` holds or nothing is left to exchange, at most `limit` times.
/// Returns whether `done` held.
fn exchange_until(g: &mut Group, limit: usize, done: impl Fn(&Group) -> bool) -> bool {
    for _ in 0..limit {
        if done(g) {
            return true;
        }
        if !g.exchange() {
            break;
        }
    }
    done(g)
}

#[test]
fn a_healthy_group_commits_batches_and_answers_reads_while_time_stands_still() {
    let groups: [(u16, Tune); 4] = [(3, quorum), (5, quorum), (3, leases), (5, leases)];
    for (n, tune) in groups {
        let mut g = Group::tuned(n, 31, tune);
        assert!(g.run_until(5_000, |g| g.settled()), "{n} replicas settle");
        g.commit_batches(2);
        let p = g.primary().expect("a settled group has a primary");
        let view = g.replica(p).view();
        // From here on, time stands still: no replica's tick is called.
        let frozen = g.now;
        for round in 0..5 {
            let last = g.submit(p, &[b"no tick"]).expect("the primary takes it");
            assert!(
                exchange_until(&mut g, 20, |g| g.replica(p).commit() >= last),
                "{n} replicas, batch {round}: committed without a tick"
            );
            let head = g.replica(p).head();
            g.read(p, round).expect("the primary takes the read");
            assert!(
                exchange_until(&mut g, 20, |g| g.nodes[p]
                    .reads
                    .iter()
                    .any(|(id, _)| *id == round)),
                "{n} replicas, read {round}: answered without a tick"
            );
            assert!(
                g.nodes[p].reads.contains(&(round, Ok(head))),
                "{n} replicas, read {round}: {:?}",
                g.nodes[p].reads
            );
        }
        assert_eq!(g.now, frozen, "time stood still");
        assert_eq!(g.primary(), Some(p));
        assert_eq!(g.replica(p).view(), view);
        // Every backup holds every batch, though it learns that they are
        // committed only from the next batch or heartbeat.
        let head = g.replica(p).head();
        for (i, r) in g.up() {
            assert_eq!(r.head(), head, "replica {i} holds every batch");
        }
    }
}
