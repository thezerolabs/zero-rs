//! Replies and pushes that have arrived and wait to be received.

use std::collections::VecDeque;

use zr_gateway::{Outbound, Reply};

/// How much room the queue keeps once it has been emptied.
const KEEP: usize = 64;

/// What an item counts for beyond the bytes it carries: about what holding
/// one costs.
pub(crate) const ITEM: usize = 64;

/// What has arrived for the caller while a call was waiting for something
/// else, oldest first.
///
/// The queue has limits, on its items and on their bytes, but does not
/// enforce them on its own: whoever fills it asks
/// [`is_full`](Inbox::is_full) before taking anything more from the
/// connection, and leaves the rest there. That is what holds the queue to
/// its limits without ever dropping a reply.
#[derive(Debug)]
pub(crate) struct Inbox {
    queue: VecDeque<Outbound>,
    max: usize,
    /// What the items waiting count for, by [`weight`].
    bytes: usize,
    max_bytes: usize,
}

impl Inbox {
    /// An empty queue that holds at most `max` items, and never less than
    /// one, with no limit on their bytes until
    /// [`set_max_bytes`](Inbox::set_max_bytes) sets one.
    pub(crate) fn new(max: usize) -> Inbox {
        Inbox {
            queue: VecDeque::new(),
            max: max.max(1),
            bytes: 0,
            max_bytes: usize::MAX,
        }
    }

    /// Changes the limit on items. Items already queued stay queued.
    pub(crate) fn set_max(&mut self, max: usize) {
        self.max = max.max(1);
    }

    /// Changes the limit on bytes. Items already queued stay queued.
    pub(crate) fn set_max_bytes(&mut self, max_bytes: usize) {
        self.max_bytes = max_bytes;
    }

    /// The most items the queue is meant to hold.
    pub(crate) fn max(&self) -> usize {
        self.max
    }

    /// The most bytes the queue is meant to hold.
    pub(crate) fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// How many items are waiting.
    pub(crate) fn len(&self) -> usize {
        self.queue.len()
    }

    /// What the items waiting count for, by [`weight`].
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Whether the queue holds as much as it is meant to, by its items or by
    /// their bytes. An empty queue always has room for one item, however
    /// large.
    pub(crate) fn is_full(&self) -> bool {
        self.queue.len() >= self.max || (!self.queue.is_empty() && self.bytes >= self.max_bytes)
    }

    /// Adds an item behind the ones already waiting.
    pub(crate) fn push(&mut self, outbound: Outbound) {
        self.bytes += weight(&outbound);
        self.queue.push_back(outbound);
    }

    /// Takes the item that has waited longest.
    pub(crate) fn pop(&mut self) -> Option<Outbound> {
        let outbound = self.queue.pop_front();
        if let Some(outbound) = &outbound {
            self.bytes -= weight(outbound);
        }
        if self.queue.is_empty() && self.queue.capacity() > KEEP {
            self.queue.shrink_to(KEEP);
        }
        outbound
    }

    /// Iterates over queued items starting at index `start` (`0` is the oldest).
    pub(crate) fn iter_from(&self, start: usize) -> impl Iterator<Item = &Outbound> {
        self.queue.iter().skip(start)
    }
}

/// What an item counts for against the limit on bytes: the bytes it
/// carries, its body, its topic or the text of a refusal, and a fixed
/// amount for the item itself.
pub(crate) fn weight(outbound: &Outbound) -> usize {
    let carried = match &outbound.reply {
        Reply::Accepted { body, .. }
        | Reply::Rejected { body }
        | Reply::Answer { body, .. }
        | Reply::Blob { body, .. } => body.len(),
        Reply::Push { topic, body, .. } => topic.len() + body.len(),
        Reply::Lagged { topic, .. } => topic.len(),
        Reply::Refused(refusal) => refusal.detail.len(),
        Reply::Boundaries { boundaries } => size_of_val(boundaries.as_slice()),
        Reply::Signalled
        | Reply::Subscribed { .. }
        | Reply::Unsubscribed
        | Reply::BlobStored { .. }
        | Reply::Durable { .. }
        | Reply::Withheld { .. }
        | Reply::ReplyErased { .. } => 0,
        _ => 0,
    };
    ITEM + carried
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_gateway::Reply;

    fn item(request: u64) -> Outbound {
        Outbound {
            request,
            reply: Reply::Signalled,
            promised: None,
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
    fn it_is_full_at_its_limit_of_bytes_and_an_empty_one_takes_any_item() {
        let answer = |request: u64, len: usize| Outbound {
            request,
            reply: Reply::Answer {
                position: zr_core::Position {
                    partition: 0,
                    lsn: zr_core::Lsn(1),
                },
                body: vec![7u8; len].into(),
            },
            promised: None,
        };
        let mut inbox = Inbox::new(100);
        inbox.set_max_bytes(1_000);
        assert_eq!(inbox.max_bytes(), 1_000);
        // An item larger than the limit still fits in an empty queue.
        inbox.push(answer(1, 5_000));
        assert!(inbox.is_full());
        assert_eq!(inbox.bytes(), ITEM + 5_000);
        assert_eq!(inbox.pop(), Some(answer(1, 5_000)));
        assert_eq!(inbox.bytes(), 0);
        assert!(!inbox.is_full());

        inbox.push(answer(2, 500));
        assert!(!inbox.is_full());
        inbox.push(answer(3, 500));
        assert!(inbox.is_full());
        assert_eq!(inbox.len(), 2);
        inbox.pop();
        assert!(!inbox.is_full());
        // Items without bytes of their own count for something too.
        for request in 4..20 {
            inbox.push(item(request));
        }
        assert!(inbox.is_full());
        while inbox.pop().is_some() {}
        assert_eq!(inbox.bytes(), 0);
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
