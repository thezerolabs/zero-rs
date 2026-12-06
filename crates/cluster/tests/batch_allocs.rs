//! The heap allocations a primary and a backup make for a batch, from the
//! primary taking it to both having it committed: the count is pinned, so
//! that nothing is added to the path of a prepare or of its acknowledgement
//! unseen.
//!
//! Only the allocations of the thread that calls the replicas are counted.
//! The test harness's own thread makes two allocations, of 48 and 96 bytes,
//! as it starts the test; a loaded machine can run them late, inside a
//! count, and a count of every thread then took them in.

mod support;

use std::collections::VecDeque;

use support::Group;
use zero_rs_cluster::{DiskDone, Message, Output, Replica};
use zr_base::alloc::Counting;
use zr_core::Records;

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// The most allocations the two replicas may make for [`BATCHES`] batches:
/// what they made when the count was first taken.
const LIMIT: u64 = 4_404;
/// The batches counted.
const BATCHES: u64 = 1_000;
/// The batches that go through before the count starts.
const WARM: u64 = 64;

/// A primary and one of its backups, taken out of their group and driven by
/// hand: only what the replicas do in their calls is counted.
struct Pair {
    replicas: [Replica; 2],
    numbers: [u16; 2],
    now: u64,
    out: Vec<Output>,
    /// Messages on their way to each of the two.
    inbox: [VecDeque<Message>; 2],
    /// Disk operations each of the two has given and not been answered.
    disk: [usize; 2],
    made: u64,
}

impl Pair {
    /// Calls replica `i` and takes what it asked for: messages for the
    /// other one are kept for it, and its disk operations wait their turn.
    fn call(&mut self, i: usize, f: impl FnOnce(&mut Replica, u64, &mut Vec<Output>)) {
        ALLOCATOR.start_here();
        f(&mut self.replicas[i], self.now, &mut self.out);
        self.made += ALLOCATOR.stop();
        let other = 1 - i;
        for o in self.out.drain(..) {
            match o {
                Output::Send { to, message } if to == self.numbers[other] => {
                    self.inbox[other].push_back(message);
                }
                Output::Disk(_) => self.disk[i] += 1,
                _ => {}
            }
        }
    }

    /// Delivers every message and answers every disk operation, until
    /// neither replica has anything left to do.
    fn settle(&mut self) {
        loop {
            let mut busy = false;
            for i in 0..2 {
                if let Some(m) = self.inbox[i].pop_front() {
                    self.call(i, |r, now, out| r.receive(now, m, out));
                    busy = true;
                }
                if self.disk[i] > 0 {
                    self.disk[i] -= 1;
                    self.call(i, |r, now, out| r.disk_done(now, DiskDone::Done, out));
                    busy = true;
                }
            }
            if !busy {
                return;
            }
        }
    }

    /// Takes one batch at the primary and sees it through.
    fn batch(&mut self, records: &Records) {
        let mut taken = None;
        self.call(0, |r, _, out| taken = Some(r.submit(records, out)));
        let last = taken
            .expect("the primary was called")
            .expect("the primary takes the batch");
        self.settle();
        assert_eq!(self.replicas[0].commit(), last, "the batch is committed");
        assert_eq!(self.replicas[1].head(), last, "the backup holds it");
    }
}

#[test]
fn a_batch_from_its_prepare_to_its_commit_allocates_no_more_than_the_count_pinned_here() {
    let mut g = Group::new(3, 43);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    while g.exchange() {}
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    let mut pair = Pair {
        replicas: [
            g.nodes[p].replica.take().unwrap(),
            g.nodes[b].replica.take().unwrap(),
        ],
        numbers: [p as u16, b as u16],
        now: g.now,
        out: Vec::with_capacity(64),
        inbox: [VecDeque::with_capacity(64), VecDeque::with_capacity(64)],
        disk: [0, 0],
        made: 0,
    };
    let mut records = Records::new();
    records.push(&[7u8; 100]);
    for _ in 0..WARM {
        pair.batch(&records);
    }
    pair.made = 0;
    for _ in 0..BATCHES {
        pair.batch(&records);
    }
    let made = pair.made;
    eprintln!("{made} allocations for {BATCHES} batches at a primary and a backup");
    assert!(
        made <= LIMIT,
        "{made} allocations for {BATCHES} batches, where {LIMIT} are allowed"
    );
}
