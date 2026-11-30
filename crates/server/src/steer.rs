//! Passing HTTP/3 datagrams from the edge they land on to the edge that
//! holds their connection.
//!
//! Where every edge serves HTTP/3 on a socket of its own, the system hands
//! each datagram to an edge by a hash of its addresses. When a client's
//! address changes, its datagrams land on another edge than the one that
//! holds its connection. The connection IDs name the edge that issued them
//! (see [`QuicGroup`]), so the edge a datagram lands on passes it on to the
//! one it belongs to, over a bounded queue, and wakes it.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
    knocked: Arc<AtomicBool>,
}

impl Steer {
    /// One for each edge of `group`, by index, given each edge's waker.
    pub(crate) fn all(group: &QuicGroup, wakers: &[Arc<Waker>]) -> Vec<Steer> {
        let (doors, inboxes): (Vec<Door>, Vec<_>) = wakers
            .iter()
            .map(|waker| {
                let (queue, inbox) = sync_channel(WAITING);
                let knocked = Arc::new(AtomicBool::new(false));
                let door = Door {
                    queue,
                    knocked: knocked.clone(),
                    waker: waker.clone(),
                };
                (door, (inbox, knocked))
            })
            .unzip();
        inboxes
            .into_iter()
            .enumerate()
            .map(|(member, (inbox, knocked))| Steer {
                member,
                group: group.clone(),
                doors: doors.clone(),
                inbox,
                knocked,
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
    /// already. The datagram is dropped when too many wait for that edge,
    /// or it has stopped.
    pub(crate) fn pass(&self, to: usize, arrival: Arrival, data: &[u8]) {
        let Some(door) = self.doors.get(to) else {
            return;
        };
        if data.len() > LONGEST {
            return;
        }
        let passed = Passed {
            arrival,
            data: data.to_vec(),
        };
        if door.queue.try_send(passed).is_ok() && !door.knocked.swap(true, Ordering::SeqCst) {
            let _ = door.waker.wake();
        }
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
        self.inbox.try_recv().ok()
    }
}
