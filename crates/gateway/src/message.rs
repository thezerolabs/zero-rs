//! The gateway message: the one shape every protocol is turned into.

use bytes::Bytes;
use zr_core::{
    BlobRef, Follow, IdemDomain, IdemKey, Lsn, Mark, Next, Place, Position, Promise, Refusal,
};

/// Identifies a request within one connection.
///
/// The carrier chooses it, and every reply and push for that request carries
/// it back. It must be unique among the connection's open requests.
pub type RequestId = u64;

/// What a message asks for.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum Kind {
    /// Change state. The outcome is written to the log before it is
    /// acknowledged.
    Command = 1,
    /// Read state. Nothing is written.
    Query = 2,
    /// Pass something on to the subscribers of a key, in order with that
    /// key's commands. Never written.
    Signal = 3,
    /// Start receiving what is published for a key.
    Subscribe = 4,
    /// Stop receiving it. The message carries the request id of the subscribe
    /// it ends, and the same key.
    Unsubscribe = 5,
    /// Be answered once a position is durable: `after` and
    /// `after_incarnation` name it. Answered [`Reply::Durable`]. Only a
    /// client that reads promises sends it.
    WaitDurable = 6,
    /// Ask for the boundary of each incarnation of a partition after one:
    /// `after` names the partition, at position 0, and `after_incarnation`,
    /// if given, the incarnation after which they are listed. Answered
    /// [`Reply::Boundaries`]. Only a client that reads promises sends it.
    Boundaries = 7,
}

impl Kind {
    /// The kind for a wire byte, if it is one.
    pub fn from_u8(b: u8) -> Option<Kind> {
        Some(match b {
            1 => Kind::Command,
            2 => Kind::Query,
            3 => Kind::Signal,
            4 => Kind::Subscribe,
            5 => Kind::Unsubscribe,
            6 => Kind::WaitDurable,
            7 => Kind::Boundaries,
            _ => return None,
        })
    }
}

/// The name the checks see on a request to store a blob. It comes as a
/// command, since it adds to what the server holds.
pub const BLOB_STORE: &str = "zr.blob.store";

/// The name the checks see on a request to load a blob. It comes as a query.
pub const BLOB_LOAD: &str = "zr.blob.load";

/// The key that `value` is, if it is exactly 32 hex digits.
fn raw_idem(value: &[u8]) -> Option<IdemKey> {
    if value.len() != 32 || !value.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let text = std::str::from_utf8(value).ok()?;
    u128::from_str_radix(text, 16).ok().map(IdemKey)
}

/// What a protocol carries in place of an idempotency key, from which the
/// gateway derives one: an HTTP or MQTT value that is not 32 hex digits, an
/// SMTP message's content and envelope, or a JMAP request's id and the place
/// of a call in it.
///
/// The gateway derives the key with the deployment's derivation key, which
/// no protocol holds, sets [`Message::idem`] to it and clears
/// [`Message::idem_input`], before the checks or anything else look at the
/// message. A message that carries a key of its own keeps it. The input is
/// never sent on the wire: what a native client sends is a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdemInput {
    /// The protocol that carried it.
    pub domain: IdemDomain,
    /// The bytes the key is derived from.
    pub input: Bytes,
}

/// Where a query waits or a subscription resumes after.
///
/// Queries keep an inline [`Position`]; a subscription resuming after a mark
/// carries a boxed [`Mark`] so that [`Message`] stays the same size on every
/// command.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum After {
    /// A whole-record position, inline.
    Position(Position),
    /// A subscription mark: record position, fact index (or whole record), and
    /// optional run token.
    Mark(Box<Mark>),
}

const _: () = assert!(std::mem::size_of::<Option<After>>() == 24);

impl After {
    /// The position named by this target.
    #[inline]
    pub fn position(&self) -> Position {
        match self {
            After::Position(p) => *p,
            After::Mark(m) => m.position(),
        }
    }

    /// This target as a [`Mark`]. A bare [`Position`] becomes a whole-record
    /// mark with no run.
    #[inline]
    pub fn mark(&self) -> Mark {
        match self {
            After::Position(p) => Mark::whole(*p),
            After::Mark(m) => **m,
        }
    }

    /// Whether this carries an explicit [`Mark`] (encoded with `HAS_MARK` on
    /// the wire).
    #[inline]
    pub fn is_mark(&self) -> bool {
        matches!(self, After::Mark(_))
    }
}

impl From<Position> for After {
    #[inline]
    fn from(position: Position) -> After {
        After::Position(position)
    }
}

impl From<Mark> for After {
    #[inline]
    fn from(mark: Mark) -> After {
        After::Mark(Box::new(mark))
    }
}

/// A message on its way in. The embedded handle takes the same thing, typed
/// and without the connection details.
///
/// Built outside this crate with [`Message::new`] and the kind-specific
/// constructors below, so that a field added later is not a breaking change.
///
/// ```
/// use zero_rs_gateway::{Kind, Message};
///
/// let msg = Message::new(Kind::Command, 1);
/// assert_eq!(msg.request, 1);
/// ```
///
/// ```compile_fail,E0639
/// use bytes::Bytes;
/// use zero_rs_gateway::{Kind, Message};
///
/// let _ = Message {
///     kind: Kind::Command,
///     request: 1,
///     name: Bytes::new(),
///     key: Bytes::new(),
///     payload: Bytes::new(),
///     idem: None,
///     idem_input: None,
///     after: None,
///     after_incarnation: None,
///     promise: None,
///     credential: Bytes::new(),
///     principal: Bytes::new(),
///     tenant: Bytes::new(),
///     early: false,
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Message {
    /// What is asked for.
    pub kind: Kind,
    /// The carrier's name for this request.
    pub request: RequestId,
    /// The name of the command, query or signal. UTF-8. May be empty.
    pub name: Bytes,
    /// The routing key. Messages with the same key are handled in order by
    /// one partition. For a subscription this is the key subscribed to.
    pub key: Bytes,
    /// The body, in whatever encoding the application chose.
    pub payload: Bytes,
    /// Makes a command safe to repeat.
    pub idem: Option<IdemKey>,
    /// What the command's idempotency key is derived from, when its
    /// protocol carries no key of its own. See [`IdemInput`].
    pub idem_input: Option<IdemInput>,
    /// For a query: do not answer before this position has been applied.
    /// For a subscription: push first everything published for the key
    /// after this position or mark, read from the log, then what is published
    /// from then on. A subscription that cannot catch up from it, because the
    /// log no longer holds what came after it or its run no longer holds, ends
    /// at once with `Lagged`.
    pub after: Option<After>,
    /// The incarnation of the partition's log that `after` belongs to, where
    /// the client named one. Without it, `after` is read in the current
    /// incarnation.
    pub after_incarnation: Option<u32>,
    /// For a command, the promise its answer waits for; for a query or a
    /// subscription, the point it reads at: [`Promise::Durable`], the
    /// durable point, or [`Promise::Replicated`], the memory point.
    ///
    /// Every message is built `Some(Durable)`, and only a carrier whose
    /// client reads promises sets another: `Some(Replicated)` where the
    /// client asked for the memory point, and `None` where it could have and
    /// did not. `None` is the partition's default promise for a command and
    /// the durable point for anything else. A client that cannot see which
    /// promise it got is never given the weaker one.
    pub promise: Option<Promise>,
    /// A credential presented with the message, such as a bearer token. The
    /// authentication check slot reads it.
    pub credential: Bytes,
    /// Who sent the message. Set by a check slot, never by the client.
    pub principal: Bytes,
    /// The tenant. Set by a check slot, never by the client.
    pub tenant: Bytes,
    /// True if the message arrived as TLS or QUIC early data, which an
    /// attacker can replay.
    pub early: bool,
    /// True when a server-side check slot classified this request or session as
    /// background catch-up traffic for partition priority admission, without
    /// altering `tenant`. Cleared by the gateway before running check slots and
    /// never decoded from the wire.
    pub background_catch_up: bool,
}

impl Message {
    /// A message of `kind` with everything else empty.
    pub fn new(kind: Kind, request: RequestId) -> Message {
        Message {
            kind,
            request,
            name: Bytes::new(),
            key: Bytes::new(),
            payload: Bytes::new(),
            idem: None,
            idem_input: None,
            after: None,
            after_incarnation: None,
            promise: Some(Promise::Durable),
            credential: Bytes::new(),
            principal: Bytes::new(),
            tenant: Bytes::new(),
            early: false,
            background_catch_up: false,
        }
    }

    /// A command.
    pub fn command(
        request: RequestId,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> Message {
        Message {
            name: name.into(),
            key: key.into(),
            payload: payload.into(),
            ..Message::new(Kind::Command, request)
        }
    }

    /// A query.
    pub fn query(
        request: RequestId,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> Message {
        Message {
            name: name.into(),
            key: key.into(),
            payload: payload.into(),
            ..Message::new(Kind::Query, request)
        }
    }

    /// A signal.
    pub fn signal(
        request: RequestId,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> Message {
        Message {
            name: name.into(),
            key: key.into(),
            payload: payload.into(),
            ..Message::new(Kind::Signal, request)
        }
    }

    /// A subscription to `key`.
    pub fn subscribe(request: RequestId, key: impl Into<Bytes>) -> Message {
        Message {
            key: key.into(),
            ..Message::new(Kind::Subscribe, request)
        }
    }

    /// The end of the subscription to `key` that was opened with `request`.
    pub fn unsubscribe(request: RequestId, key: impl Into<Bytes>) -> Message {
        Message {
            key: key.into(),
            ..Message::new(Kind::Unsubscribe, request)
        }
    }

    /// What the checks see of a request to store a blob: a command named
    /// [`BLOB_STORE`], with no payload and an empty key by default. The carrier
    /// gives it the credential, the early-data mark, and optionally a key
    /// (such as an account id) the request came with.
    pub fn store_blob(request: RequestId) -> Message {
        Message {
            name: Bytes::from_static(BLOB_STORE.as_bytes()),
            ..Message::new(Kind::Command, request)
        }
    }

    /// What the checks see of a request to load a blob: a query named
    /// [`BLOB_LOAD`], with an empty key by default. The carrier gives it the
    /// credential, the early-data mark, and optionally a key (such as an
    /// account id) the request came with; the gateway sets its payload to the
    /// canonical blob id (`<hex>-<len>`) before running checks.
    pub fn load_blob(request: RequestId) -> Message {
        Message {
            name: Bytes::from_static(BLOB_LOAD.as_bytes()),
            ..Message::new(Kind::Query, request)
        }
    }

    /// Sets the idempotency key.
    pub fn with_idem(mut self, idem: IdemKey) -> Message {
        self.idem = Some(idem);
        self
    }

    /// Marks whether a server-side check classified this message as background
    /// catch-up traffic.
    pub fn with_background_catch_up(mut self, catch_up: bool) -> Message {
        self.background_catch_up = catch_up;
        self
    }

    /// Sets what the idempotency key is derived from: `input`, carried by
    /// the protocol `domain`.
    pub fn with_idem_input(mut self, domain: IdemDomain, input: impl Into<Bytes>) -> Message {
        self.idem_input = Some(IdemInput {
            domain,
            input: input.into(),
        });
        self
    }

    /// Sets the idempotency key from a protocol's text field, such as an
    /// HTTP header field or an MQTT topic level: exactly 32 hex digits, in
    /// either case, are the key itself, as a native client would send it,
    /// and anything else is what the gateway derives a key from in `domain`.
    pub fn with_idem_text(self, domain: IdemDomain, value: Bytes) -> Message {
        match raw_idem(&value) {
            Some(key) => self.with_idem(key),
            None => self.with_idem_input(domain, value),
        }
    }

    /// Sets the position to wait for, for a query, or the position or mark to
    /// catch up from, for a subscription.
    pub fn with_after(mut self, after: impl Into<After>) -> Message {
        self.after = Some(after.into());
        self
    }

    /// The position of [`Message::after`], whether stored as a bare position
    /// or inside a mark.
    #[inline]
    pub fn after_position(&self) -> Option<Position> {
        self.after.as_ref().map(After::position)
    }

    /// [`Message::after`] as a [`Mark`], promoting a bare position to a
    /// whole-record mark with no run.
    #[inline]
    pub fn after_mark(&self) -> Option<Mark> {
        self.after.as_ref().map(After::mark)
    }

    /// Sets the credential.
    pub fn with_credential(mut self, credential: impl Into<Bytes>) -> Message {
        self.credential = credential.into();
        self
    }

    /// The name as text. Empty if it is not valid UTF-8.
    pub fn name_str(&self) -> &str {
        std::str::from_utf8(&self.name).unwrap_or("")
    }

    /// Whether handling the message twice has the same effect as handling it
    /// once. Only such messages are accepted as early data.
    pub fn safe_to_repeat(&self) -> bool {
        match self.kind {
            Kind::Query
            | Kind::Subscribe
            | Kind::Unsubscribe
            | Kind::WaitDurable
            | Kind::Boundaries => true,
            // A key derived from what the protocol carried makes it so as
            // much as one the client gave.
            Kind::Command => self.idem.is_some() || self.idem_input.is_some(),
            Kind::Signal => false,
        }
    }
}

/// Something on its way out to a connection: the answer to a request, or a
/// push for a subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outbound {
    /// The request it belongs to.
    pub request: RequestId,
    /// What happened.
    pub reply: Reply,
    /// Where the partition stood when it was sent, for a client that reads
    /// promises. `None` says incarnation 0 and durable through the reply's
    /// own position: true of every answer that waited for the durable point.
    pub promised: Option<Promised>,
}

impl Outbound {
    /// The reply to `request`, durable.
    pub fn new(request: RequestId, reply: Reply) -> Outbound {
        Outbound {
            request,
            reply,
            promised: None,
        }
    }

    /// The promise a reply that names a position reached: replicated if its
    /// position is above the durable point it was sent with, durable if not.
    /// `None` for a reply that names no position.
    pub fn promise(&self) -> Option<Promise> {
        let position = self.reply.position()?;
        Some(match self.promised {
            Some(p) if position.lsn > p.durable_through => Promise::Replicated,
            _ => Promise::Durable,
        })
    }
}

/// Where a partition stood when a reply was sent: what a reply that names a
/// position carries to a client that reads promises.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Promised {
    /// The incarnation of the partition's log the position belongs to.
    pub incarnation: u32,
    /// The partition's durable point: every position at or below it is
    /// durable.
    pub durable_through: Lsn,
}

/// The outcome of a request, or one item of a subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reply {
    /// The command was accepted and its facts are durable.
    Accepted {
        /// Where its record is in the log.
        position: Position,
        /// The application's reply, encoded.
        body: Bytes,
    },
    /// The application turned the command down. Nothing was written.
    Rejected {
        /// The application's rejection, encoded.
        body: Bytes,
    },
    /// The answer to a query.
    Answer {
        /// The position the answer reflects.
        position: Position,
        /// The application's answer, encoded.
        body: Bytes,
    },
    /// The signal was passed on.
    Signalled,
    /// The subscription is in place. Pushes follow, carrying the same
    /// request.
    Subscribed {
        /// Everything published after this mark will be pushed.
        mark: Mark,
    },
    /// The subscription has ended at the client's request.
    Unsubscribed,
    /// One published item.
    Push {
        /// The key it was published for.
        topic: Bytes,
        /// The record position and fact index of the item,
        /// [`Fact::WHOLE`](zr_core::Fact::WHOLE) for a signal, or
        /// [`Fact::UNTOLD`](zr_core::Fact::UNTOLD) when the connection did not
        /// carry an index.
        place: Place,
        /// The item, encoded by the application.
        body: Bytes,
    },
    /// The subscription was dropped because the client fell too far behind.
    /// The client should read the state again and subscribe again.
    Lagged {
        /// The key subscribed to.
        topic: Bytes,
        /// Where the subscription ended: read the state at or after this
        /// position, then subscribe again.
        position: Position,
    },
    /// A blob was stored.
    BlobStored {
        /// Its name.
        blob: BlobRef,
    },
    /// The content of a stored blob.
    Blob {
        /// Its name.
        blob: BlobRef,
        /// Its content.
        body: Bytes,
    },
    /// The gateway or the engine refused the message. The application never
    /// saw it.
    Refused(Refusal),
    /// The answer to [`Kind::WaitDurable`]: the position is durable in that
    /// incarnation.
    Durable {
        /// The incarnation of the partition's log.
        incarnation: u32,
        /// The position, at or below the durable point.
        position: Position,
    },
    /// The answer to [`Kind::Boundaries`]: each incarnation asked for, with
    /// the last position it kept, in order.
    Boundaries {
        /// The incarnations and their boundaries.
        boundaries: Vec<(u32, Lsn)>,
    },
    /// The command was accepted and its facts are durable, as
    /// [`Reply::Accepted`] says, but its reply does not fit a frame the
    /// client takes, so it is not sent. A carrier sends this in place of
    /// the reply only to a client that has said it reads it. Sending the
    /// command again with the same idempotency key gets the same answer and
    /// does not carry it out again.
    Withheld {
        /// Where its record is in the log.
        position: Position,
        /// The length of the reply that was not sent, in bytes.
        len: u64,
    },
    /// The command was accepted earlier under this idempotency key, as
    /// [`Reply::Accepted`] says, and its stored reply was later erased by a
    /// cryptographic erasure of its placement key. A carrier sends this only
    /// to a client that has said it reads it; any other client receives
    /// [`RefusalCode::Internal`](zr_core::RefusalCode::Internal). Sending the
    /// command again with the same idempotency key gets the same answer and
    /// does not carry it out again.
    ReplyErased {
        /// Where the original record is in the log.
        position: Position,
    },
}

impl Reply {
    /// Whether this ends its request. A subscription stays open after
    /// `Subscribed` and after each `Push`.
    pub fn is_final(&self) -> bool {
        !matches!(self, Reply::Subscribed { .. } | Reply::Push { .. })
    }

    /// The position of a reply that names one from the log, which a client
    /// that reads promises gets with where the partition stood: an accepted
    /// command, an answer, a subscription, a push, a lag, a withheld reply
    /// and an erased reply. `None` for every other reply, [`Reply::Durable`]
    /// among them, which carries its incarnation itself.
    pub fn position(&self) -> Option<Position> {
        match self {
            Reply::Accepted { position, .. }
            | Reply::Answer { position, .. }
            | Reply::Lagged { position, .. }
            | Reply::Withheld { position, .. }
            | Reply::ReplyErased { position } => Some(*position),
            Reply::Subscribed { mark } => Some(mark.position()),
            Reply::Push { place, .. } => Some(place.position()),
            Reply::Rejected { .. }
            | Reply::Signalled
            | Reply::Unsubscribed
            | Reply::BlobStored { .. }
            | Reply::Blob { .. }
            | Reply::Refused(_)
            | Reply::Durable { .. }
            | Reply::Boundaries { .. } => None,
        }
    }

    /// Folds this reply into `follow`. For [`Reply::Lagged`], returns
    /// [`Next::ResumeAfter`] if at least one push came since the last
    /// `Subscribed`, and [`Next::ReadState`] otherwise.
    pub fn follow(&self, follow: &mut Follow) -> Option<Next> {
        match self {
            Reply::Subscribed { mark } => {
                follow.subscribed(*mark);
                None
            }
            Reply::Push { place, .. } => {
                follow.push(*place);
                None
            }
            Reply::Lagged { position, .. } => Some(follow.lagged(*position)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pos(lsn: u64) -> Position {
        Position {
            partition: 0,
            lsn: Lsn(lsn),
        }
    }

    #[test]
    fn gateway_structs_keep_their_size_at_base() {
        assert_eq!(std::mem::size_of::<Option<After>>(), 24);
        assert_eq!(std::mem::size_of::<Reply>(), 88);
        assert_eq!(std::mem::size_of::<Outbound>(), 120);
        assert_eq!(std::mem::size_of::<Message>(), 320);
    }

    #[test]
    fn follow_says_read_the_state_for_a_lagged_with_no_push_since_subscribed() {
        let mut follow = Follow::new();
        let sub = Reply::Subscribed {
            mark: Mark::index(pos(4), 1),
        };
        assert_eq!(sub.follow(&mut follow), None);
        let lag = Reply::Lagged {
            topic: Bytes::from_static(b"k"),
            position: pos(9),
        };
        assert_eq!(lag.follow(&mut follow), Some(Next::ReadState(pos(9))));
    }

    #[test]
    fn follow_says_resume_after_the_mark_for_a_lagged_after_a_push() {
        let mut follow = Follow::new();
        let sub = Reply::Subscribed {
            mark: Mark::whole(pos(0)),
        };
        assert_eq!(sub.follow(&mut follow), None);
        let push = Reply::Push {
            topic: Bytes::from_static(b"k"),
            place: Place::index(pos(4), 2),
            body: Bytes::from_static(b"item"),
        };
        assert_eq!(push.follow(&mut follow), None);
        let lag = Reply::Lagged {
            topic: Bytes::from_static(b"k"),
            position: pos(5),
        };
        assert_eq!(
            lag.follow(&mut follow),
            Some(Next::ResumeAfter(Mark::index(pos(4), 2)))
        );
    }
}
