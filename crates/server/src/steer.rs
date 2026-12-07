//! Passing HTTP/3 datagrams from the edge they land on to the edge that
//! holds their connection.
//!
//! Where every edge serves HTTP/3 on a socket of its own, the system hands
//! each datagram to an edge by a hash of its addresses. When a client's
//! address changes, its datagrams land on another edge than the one that
//! holds its connection. The connection IDs name the edge that issued them
//! (see [`QuicGroup`]), so the edge a datagram lands on passes it on to the
//! one it belongs to, over a bounded queue, and wakes it.

use std::cell::Cell;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

use mio::Waker;
use zr_transport::QuicGroup;

/// How many datagrams passed on may wait for an edge. More are dropped, as
/// the network drops datagrams, and QUIC sends them again.
const WAITING: usize = 1024;

/// The longest datagram passed on: every endpoint tells its peers to send
/// none longer.
const LONGEST: usize = zr_transport::LONGEST_DATAGRAM as usize;

/// What the edge that read a datagram knows of it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Arrival {
    /// The HTTP/3 listener's place in the configuration.
    pub(crate) listener: usize,
    pub(crate) peer: SocketAddr,
    /// The address it was sent to, where the system tells.
    pub(crate) local_ip: Option<IpAddr>,
    /// The congestion notification bits of its IP header, where the system
    /// tells.
    pub(crate) ecn: Option<u8>,
}

/// A datagram passed on.
pub(crate) struct Passed {
    pub(crate) arrival: Arrival,
    pub(crate) data: Vec<u8>,
}

/// The way in to one edge.
#[derive(Clone)]
struct Door {
    queue: SyncSender<Passed>,
    /// Permits currently reserved for queued or in-flight datagrams so full
    /// queues drop before copying or allocating `Vec<u8>`.
    queued: Arc<AtomicUsize>,
    /// Set when the receiving edge's [`Steer`] drops so stopped targets drop
    /// before copying or allocating.
    closed: Arc<AtomicBool>,
    /// Set once something is passed, until the edge looks.
    knocked: Arc<AtomicBool>,
    waker: Arc<Waker>,
}

/// An edge's part in passing datagrams on.
pub(crate) struct Steer {
    /// The edge's index, which is its number in the group.
    member: usize,
    group: QuicGroup,
    /// Every edge's door, by index.
    doors: Vec<Door>,
    inbox: Receiver<Passed>,
    queued: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    knocked: Arc<AtomicBool>,
    /// The datagrams this edge dropped instead of passing them on. Only the
    /// edge's own thread passes datagrams on and reads this.
    dropped: Cell<u64>,
}

impl Drop for Steer {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}

impl Steer {
    /// One for each edge of `group`, by index, given each edge's waker.
    pub(crate) fn all(group: &QuicGroup, wakers: &[Arc<Waker>]) -> Vec<Steer> {
        let (doors, inboxes): (Vec<Door>, Vec<_>) = wakers
            .iter()
            .map(|waker| {
                let (queue, inbox) = sync_channel(WAITING);
                let queued = Arc::new(AtomicUsize::new(0));
                let closed = Arc::new(AtomicBool::new(false));
                let knocked = Arc::new(AtomicBool::new(false));
                let door = Door {
                    queue,
                    queued: queued.clone(),
                    closed: closed.clone(),
                    knocked: knocked.clone(),
                    waker: waker.clone(),
                };
                (door, (inbox, queued, closed, knocked))
            })
            .unzip();
        inboxes
            .into_iter()
            .enumerate()
            .map(|(member, (inbox, queued, closed, knocked))| Steer {
                member,
                group: group.clone(),
                doors: doors.clone(),
                inbox,
                queued,
                closed,
                knocked,
                dropped: Cell::new(0),
            })
            .collect()
    }

    /// The edge a datagram belongs to, when that is another than this one.
    pub(crate) fn elsewhere(&self, datagram: &[u8]) -> Option<usize> {
        self.group
            .member_of(datagram)
            .filter(|&member| member != self.member)
    }

    /// Passes a datagram to edge `to`, and wakes it unless it was woken
    /// already. The datagram is dropped without copying or allocating, and
    /// counted, when too many wait for that edge, it has stopped, or it is
    /// longer than any endpoint lets its peers send.
    pub(crate) fn pass(&self, to: usize, arrival: Arrival, data: &[u8]) {
        let door = self.doors.get(to).filter(|_| data.len() <= LONGEST);
        let Some(door) = door else {
            self.dropped.set(self.dropped.get() + 1);
            return;
        };
        if door.closed.load(Ordering::Acquire)
            || door
                .queued
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    (n < WAITING).then_some(n + 1)
                })
                .is_err()
        {
            self.dropped.set(self.dropped.get() + 1);
            return;
        }
        let passed = Passed {
            arrival,
            data: data.to_vec(),
        };
        if door.queue.try_send(passed).is_err() {
            door.queued.fetch_sub(1, Ordering::Release);
            self.dropped.set(self.dropped.get() + 1);
            return;
        }
        if !door.knocked.swap(true, Ordering::SeqCst) {
            let _ = door.waker.wake();
        }
    }

    /// How many datagrams this edge has dropped instead of passing them on.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.get()
    }

    /// Whether datagrams were passed to this edge since it last looked.
    /// Looking clears the mark, so it comes before taking them.
    pub(crate) fn knocked(&self) -> bool {
        self.knocked.swap(false, Ordering::SeqCst)
    }

    /// Marks that datagrams are still waiting, for the edge to look again.
    pub(crate) fn knock_again(&self) {
        self.knocked.store(true, Ordering::SeqCst);
    }

    /// The next datagram passed to this edge, if there is one.
    pub(crate) fn take(&self) -> Option<Passed> {
        let passed = self.inbox.try_recv().ok()?;
        self.queued.fetch_sub(1, Ordering::Release);
        Some(passed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mio::{Poll, Token};

    /// The parts of two edges in passing datagrams on, and the polls their
    /// wakers belong to.
    fn two_edges() -> (Vec<Steer>, Vec<Poll>) {
        let group = QuicGroup::new(2).unwrap();
        let polls: Vec<Poll> = (0..2).map(|_| Poll::new().unwrap()).collect();
        let wakers: Vec<Arc<Waker>> = polls
            .iter()
            .map(|poll| Arc::new(Waker::new(poll.registry(), Token(0)).unwrap()))
            .collect();
        (Steer::all(&group, &wakers), polls)
    }

    #[test]
    fn every_datagram_an_edge_does_not_pass_on_is_counted() {
        let (mut steers, _polls) = two_edges();
        let arrival = Arrival {
            listener: 0,
            peer: "127.0.0.1:4433".parse().unwrap(),
            local_ip: None,
            ecn: None,
        };
        let datagram = [7u8; 1200];
        // As many as may wait for the other edge are passed on.
        for _ in 0..WAITING {
            steers[0].pass(1, arrival, &datagram);
        }
        assert_eq!(steers[0].dropped(), 0);
        // One more is dropped, since the other edge has taken none.
        steers[0].pass(1, arrival, &datagram);
        assert_eq!(steers[0].dropped(), 1);
        // Once it takes one there is room for one more.
        assert!(steers[1].take().is_some());
        steers[0].pass(1, arrival, &datagram);
        assert_eq!(steers[0].dropped(), 1);
        // A datagram longer than any endpoint lets its peers send is
        // dropped, with room or without.
        assert!(steers[1].take().is_some());
        steers[0].pass(1, arrival, &vec![7; LONGEST + 1]);
        assert_eq!(steers[0].dropped(), 2);
        // So is one for an edge the group does not have.
        steers[0].pass(2, arrival, &datagram);
        assert_eq!(steers[0].dropped(), 3);
        // What was dropped is counted by the edge that dropped it.
        assert_eq!(steers[1].dropped(), 0);
        // And one for an edge that has stopped, whose queue is gone.
        assert_eq!(steers[1].queued.load(Ordering::Acquire), WAITING - 1);
        let closed = steers[1].closed.clone();
        let queued = steers[1].queued.clone();
        drop(steers.pop());
        assert!(closed.load(Ordering::Acquire));
        steers[0].pass(1, arrival, &datagram);
        assert_eq!(steers[0].dropped(), 4);
        assert_eq!(queued.load(Ordering::Acquire), WAITING - 1);
    }

    #[test]
    fn queued_permit_count_returns_to_zero_when_drained() {
        let (steers, _polls) = two_edges();
        let arrival = Arrival {
            listener: 0,
            peer: "127.0.0.1:4433".parse().unwrap(),
            local_ip: None,
            ecn: None,
        };
        let datagram = [3u8; 64];
        for _ in 0..WAITING + 10 {
            steers[0].pass(1, arrival, &datagram);
        }
        assert_eq!(steers[0].dropped(), 10);
        assert_eq!(steers[1].queued.load(Ordering::Acquire), WAITING);
        let mut taken = 0;
        while steers[1].take().is_some() {
            taken += 1;
        }
        assert_eq!(taken, WAITING);
        assert_eq!(steers[1].queued.load(Ordering::Acquire), 0);
        assert!(steers[1].take().is_none());
        assert_eq!(steers[1].queued.load(Ordering::Acquire), 0);
    }
}
