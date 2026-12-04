//! What a client that connects again hands out before anything it reads
//! from then on: what came on a connection that was lost, and its own word
//! for the requests on it that may not be sent again.

use std::collections::VecDeque;
use std::sync::Arc;

use zr_core::{Refusal, RefusalCode};
use zr_gateway::{Outbound, Reply, RequestId};
use zr_wire::ClientEvent;

use crate::inbox::{ITEM, weight};

/// How much room the queue keeps once it has been emptied.
const KEEP: usize = 64;

/// One thing to hand out.
#[derive(Debug)]
enum Kept {
    /// What the server sent.
    Event(Box<ClientEvent>),
    /// A request that was in flight on a connection that was lost and may
    /// not be sent again, with why it was lost. The reason is shared by
    /// every request the loss took, so that each costs a few bytes.
    Lost(RequestId, Arc<str>),
}

/// What is handed out first, oldest first, with a count of the replies and
/// pushes in it and of what they weigh, as the inbox counts them.
///
/// The queue has no limit of its own. The client holds it to the inbox's
/// limits by refusing to send more while the two together are at them
/// (`Client::make_room`), so that a caller that only sends across many
/// losses is told to receive first.
#[derive(Debug, Default)]
pub(crate) struct Replay {
    queue: VecDeque<Kept>,
    /// How many replies and pushes are waiting.
    items: usize,
    /// What they count for, by [`weight`].
    bytes: usize,
}

impl Replay {
    /// Whether nothing at all is waiting, a pong included.
    pub(crate) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// How many replies and pushes are waiting.
    pub(crate) fn items(&self) -> usize {
        self.items
    }

    /// What the replies and pushes waiting count for, by [`weight`].
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Adds what the server sent behind what is waiting.
    pub(crate) fn push_event(&mut self, event: ClientEvent) {
        if let ClientEvent::Outbound(outbound) = &event {
            self.items += 1;
            self.bytes += weight(outbound);
        }
        self.queue.push_back(Kept::Event(Box::new(event)));
    }

    /// Adds the client's own word for a request that may not be sent again:
    /// a refusal with the code `Unknown` whose detail is `why`.
    pub(crate) fn push_lost(&mut self, request: RequestId, why: Arc<str>) {
        self.items += 1;
        self.bytes += ITEM + why.len();
        self.queue.push_back(Kept::Lost(request, why));
    }

    /// Takes what has waited longest.
    pub(crate) fn pop(&mut self) -> Option<ClientEvent> {
        let event = match self.queue.pop_front()? {
            Kept::Event(event) => *event,
            Kept::Lost(request, why) => {
                let refusal = Refusal::new(RefusalCode::Unknown, why.to_string());
                ClientEvent::Outbound(Outbound {
                    request,
                    reply: Reply::Refused(refusal),
                    promised: None,
                })
            }
        };
        if let ClientEvent::Outbound(outbound) = &event {
            self.items -= 1;
            self.bytes -= weight(outbound);
        }
        if self.queue.is_empty() && self.queue.capacity() > KEEP {
            self.queue.shrink_to(KEEP);
        }
        Some(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_kept_comes_out_in_order_and_is_counted_while_it_waits() {
        let mut replay = Replay::default();
        assert!(replay.is_empty());
        assert_eq!(replay.pop(), None);
        let why: Arc<str> = Arc::from("the connection was lost");
        let answer = Outbound {
            request: 1,
            reply: Reply::Rejected {
                body: vec![7u8; 100].into(),
            },
            promised: None,
        };
        replay.push_event(ClientEvent::Outbound(answer.clone()));
        replay.push_event(ClientEvent::Pong(bytes::Bytes::from_static(b"p")));
        replay.push_lost(2, Arc::clone(&why));
        replay.push_lost(3, Arc::clone(&why));
        // A pong is not for the caller and is not counted.
        assert_eq!(replay.items(), 3);
        let lost = |request| Outbound {
            request,
            reply: Reply::Refused(Refusal::new(RefusalCode::Unknown, why.to_string())),
            promised: None,
        };
        let total = weight(&answer) + 2 * weight(&lost(2));
        assert_eq!(replay.bytes(), total);

        assert_eq!(replay.pop(), Some(ClientEvent::Outbound(answer.clone())));
        assert_eq!(replay.bytes(), total - weight(&answer));
        assert_eq!(
            replay.pop(),
            Some(ClientEvent::Pong(bytes::Bytes::from_static(b"p")))
        );
        assert_eq!(replay.items(), 2);
        assert_eq!(replay.pop(), Some(ClientEvent::Outbound(lost(2))));
        assert_eq!(replay.pop(), Some(ClientEvent::Outbound(lost(3))));
        assert_eq!(replay.pop(), None);
        assert!(replay.is_empty());
        assert_eq!((replay.items(), replay.bytes()), (0, 0));
    }

    #[test]
    fn a_request_the_loss_took_costs_a_few_bytes_whatever_the_reason() {
        // The reason is shared, and the event is kept behind a pointer, so
        // that what one loss leaves stays small next to what was in flight.
        assert!(std::mem::size_of::<Kept>() <= 32);
    }
}
