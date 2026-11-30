//! Replies and pushes that have arrived and wait to be received.

use std::collections::VecDeque;

use zr_gateway::Outbound;

/// How much room the queue keeps once it has been emptied.
const KEEP: usize = 64;

/// What has arrived for the caller while a call was waiting for something
/// else, oldest first.
///
/// The queue has a limit, but does not enforce it on its own: whoever fills
/// it asks [`is_full`](Inbox::is_full) before taking anything more from the
/// connection, and leaves the rest there. That is what holds the queue to
/// its limit without ever dropping a reply.
#[derive(Debug)]
pub(crate) struct Inbox {
    queue: VecDeque<Outbound>,
    max: usize,
}

impl Inbox {
    /// An empty queue that holds at most `max` items, and never less than
    /// one.
    pub(crate) fn new(max: usize) -> Inbox {
        Inbox {
            queue: VecDeque::new(),
            max: max.max(1),
        }
    }

    /// Changes the limit. Items already queued stay queued.
    pub(crate) fn set_max(&mut self, max: usize) {
        self.max = max.max(1);
    }

    /// The most items the queue is meant to hold.
    pub(crate) fn max(&self) -> usize {
        self.max
    }

    /// How many items are waiting.
    pub(crate) fn len(&self) -> usize {
        self.queue.len()
    }

    /// Whether the queue holds as much as it is meant to.
    pub(crate) fn is_full(&self) -> bool {
        self.queue.len() >= self.max
    }

    /// Adds an item behind the ones already waiting.
    pub(crate) fn push(&mut self, outbound: Outbound) {
        self.queue.push_back(outbound);
    }

    /// Takes the item that has waited longest.
    pub(crate) fn pop(&mut self) -> Option<Outbound> {
        let outbound = self.queue.pop_front();
        if self.queue.is_empty() && self.queue.capacity() > KEEP {
            self.queue.shrink_to(KEEP);
        }
        outbound
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_gateway::Reply;

    fn item(request: u64) -> Outbound {
        Outbound {
            request,
            reply: Reply::Signalled,
        }
    }

    #[test]
    fn items_come_out_in_the_order_they_went_in() {
        let mut inbox = Inbox::new(8);
        assert_eq!(inbox.pop(), None);
        for request in [3, 1, 2] {
            inbox.push(item(request));
        }
        assert_eq!(inbox.len(), 3);
        assert_eq!(inbox.pop(), Some(item(3)));
        inbox.push(item(9));
        assert_eq!(inbox.pop(), Some(item(1)));
        assert_eq!(inbox.pop(), Some(item(2)));
        assert_eq!(inbox.pop(), Some(item(9)));
        assert_eq!(inbox.pop(), None);
        assert_eq!(inbox.len(), 0);
    }

    #[test]
    fn it_is_full_at_its_limit() {
        let mut inbox = Inbox::new(2);
        assert_eq!(inbox.max(), 2);
        assert!(!inbox.is_full());
        inbox.push(item(1));
        assert!(!inbox.is_full());
        inbox.push(item(2));
        assert!(inbox.is_full());
        inbox.pop();
        assert!(!inbox.is_full());
    }

    #[test]
    fn the_limit_is_never_below_one() {
        let mut inbox = Inbox::new(0);
        assert_eq!(inbox.max(), 1);
        assert!(!inbox.is_full());
        inbox.push(item(1));
        assert!(inbox.is_full());
        inbox.set_max(0);
        assert_eq!(inbox.max(), 1);
    }

    #[test]
    fn lowering_the_limit_keeps_what_is_queued() {
        let mut inbox = Inbox::new(4);
        for request in 1..=4 {
            inbox.push(item(request));
        }
        inbox.set_max(2);
        assert!(inbox.is_full());
        assert_eq!(inbox.len(), 4);
        assert_eq!(inbox.pop(), Some(item(1)));
        assert_eq!(inbox.pop(), Some(item(2)));
        assert!(inbox.is_full());
        assert_eq!(inbox.pop(), Some(item(3)));
        assert!(!inbox.is_full());
        inbox.set_max(10);
        assert!(!inbox.is_full());
    }

    #[test]
    fn memory_is_given_back_once_a_burst_has_been_taken() {
        let mut inbox = Inbox::new(10_000);
        for request in 0..10_000 {
            inbox.push(item(request));
        }
        assert!(inbox.queue.capacity() >= 10_000);
        for request in 0..10_000 {
            assert_eq!(inbox.pop(), Some(item(request)));
        }
        assert!(inbox.queue.capacity() < 1_000);
    }
}
