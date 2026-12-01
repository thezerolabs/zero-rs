//! The gateway message: the one shape every protocol is turned into.

use bytes::Bytes;
use zr_core::{BlobRef, IdemKey, Position, Refusal};

/// Identifies a request within one connection.
///
/// The carrier chooses it, and every reply and push for that request carries
/// it back. It must be unique among the connection's open requests.
pub type RequestId = u64;

/// What a message asks for.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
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
            _ => return None,
        })
    }
}

/// The name the checks see on a request to store a blob. It comes as a
/// command, since it adds to what the server holds.
pub const BLOB_STORE: &str = "zr.blob.store";

/// The name the checks see on a request to load a blob. It comes as a query.
pub const BLOB_LOAD: &str = "zr.blob.load";

/// A message on its way in. The embedded handle takes the same thing, typed
/// and without the connection details.
#[derive(Clone, Debug, PartialEq, Eq)]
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
    /// For a query: do not answer before this position has been applied.
    /// For a subscription: push first everything published for the key
    /// after this position, read from the log, then what is published from
    /// then on. A subscription that cannot catch up from it, because the log
    /// no longer holds what came after it, ends at once with `Lagged`.
    pub after: Option<Position>,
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
            after: None,
            credential: Bytes::new(),
            principal: Bytes::new(),
            tenant: Bytes::new(),
            early: false,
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
    /// [`BLOB_STORE`], with no key and no payload. The carrier gives it the
    /// credential and the early-data mark the request came with.
    pub fn store_blob(request: RequestId) -> Message {
        Message {
            name: Bytes::from_static(BLOB_STORE.as_bytes()),
            ..Message::new(Kind::Command, request)
        }
    }

    /// What the checks see of a request to load a blob: a query named
    /// [`BLOB_LOAD`], with no key and no payload. The carrier gives it the
    /// credential and the early-data mark the request came with.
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

    /// Sets the position to wait for, for a query, or to catch up from,
    /// for a subscription.
    pub fn with_after(mut self, after: Position) -> Message {
        self.after = Some(after);
        self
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
            Kind::Query | Kind::Subscribe | Kind::Unsubscribe => true,
            Kind::Command => self.idem.is_some(),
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
}

/// The outcome of a request, or one item of a subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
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
        /// Everything published after this position will be pushed.
        position: Position,
    },
    /// The subscription has ended at the client's request.
    Unsubscribed,
    /// One published item.
    Push {
        /// The key it was published for.
        topic: Bytes,
        /// The position of the record behind it, or the position current when
        /// a signal was passed on.
        position: Position,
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
}

impl Reply {
    /// Whether this ends its request. A subscription stays open after
    /// `Subscribed` and after each `Push`.
    pub fn is_final(&self) -> bool {
        !matches!(self, Reply::Subscribed { .. } | Reply::Push { .. })
    }
}
