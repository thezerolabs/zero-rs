//! The carrier interface: one protocol, spoken on one connection.

use bytes::Bytes;
use zr_core::{BlobRef, Nanos, Refusal, Timestamp};

use crate::budget::Budget;
use crate::check::Grant;
use crate::conn::Connection;
use crate::message::{Message, Outbound, RequestId};

/// A protocol adapter for one connection.
///
/// A carrier holds wire formats and nothing else. It turns what it reads from
/// the connection into gateway messages and hands them to the gateway, and it
/// turns the replies and pushes it is given into what the protocol sends. It
/// never touches the log or the state, never blocks, never reads a clock, and
/// keeps every buffer bounded.
///
/// The same carrier code runs in production, in tests against an in-memory
/// connection, and in the simulator.
pub trait Carrier: Send {
    /// Handles whatever is new: connection events, room to write, a timer
    /// that is due.
    ///
    /// The owner calls this after it has fed the connection from the network,
    /// and when the time from [`Carrier::next_timeout`] has come.
    fn drive(&mut self, conn: &mut dyn Connection, gateway: &mut dyn Dispatch, now: Nanos);

    /// Takes a reply or a push for one of this carrier's requests.
    ///
    /// The carrier must not hold unbounded output. If the client is not
    /// reading and the carrier's buffer for it is full, the carrier ends the
    /// subscription or closes the connection.
    fn deliver(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        out: Outbound,
        now: Nanos,
    );

    /// When `drive` next needs calling even if nothing arrives, if at all.
    fn next_timeout(&self) -> Option<Nanos>;

    /// Whether the carrier is finished with the connection. The owner then
    /// flushes and drops it.
    fn is_done(&self) -> bool;

    /// Asks the carrier to end the connection because the server is shutting
    /// down: take nothing new, finish what it has taken, tell the client in
    /// the protocol's own words, and then be done.
    ///
    /// Returns false if the protocol has no way to say so. The owner then
    /// closes the connection itself once nothing is on its way. The default
    /// returns false.
    fn shutdown(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        now: Nanos,
    ) -> bool {
        let _ = (conn, gateway, now);
        false
    }
}

/// What a carrier may ask of the gateway.
///
/// Every call returns at once. A refusal is known immediately; anything else
/// comes back later through [`Carrier::deliver`], carrying the request id the
/// carrier chose.
pub trait Dispatch {
    /// Hands a message to the gateway.
    ///
    /// The gateway applies its limits, the early-data rule and the check
    /// slots, finds the partition that owns the key and queues the message
    /// for it. If any of that says no, including a full queue, the refusal is
    /// returned here and nothing else happens.
    fn submit(&mut self, message: Message) -> Result<(), Refusal>;

    /// Hands the gateway a message sent with a credential that other
    /// messages share, as the messages of one batch do.
    ///
    /// A message with no credential of its own is given `shared`'s, and is
    /// then taken as [`Dispatch::submit`] would take it, with one
    /// difference: the gateway may run the checks that look at nothing but
    /// the credential (see [`Check::credential_only`](crate::Check::credential_only))
    /// once for all the messages that share it, and give the others what
    /// they decided. Every other limit and check applies to each message on
    /// its own, and a refusal refuses that message alone. A message with a
    /// credential of its own is taken as [`Dispatch::submit`] takes it.
    ///
    /// The default gives the message the shared credential and calls
    /// [`Dispatch::submit`] (D261).
    fn submit_shared(
        &mut self,
        mut message: Message,
        shared: &mut SharedCredential,
    ) -> Result<(), Refusal> {
        if message.credential.is_empty() {
            message.credential = shared.credential().clone();
        }
        self.submit(message)
    }

    /// Judges a message as [`Dispatch::submit`] would, and routes nothing.
    ///
    /// For a protocol whose client says who it is before it sends
    /// anything, as MQTT does with CONNECT and SMTP with AUTH. The carrier
    /// makes a message that carries the credential, under a name it
    /// reserves for the purpose, and learns here whether the gateway's size
    /// limits and check slots let it through. Every check runs, as for any
    /// message, so one that counts or that decides by name sees it too.
    ///
    /// Nothing is queued, nothing is counted as waiting for an answer and
    /// no reply comes: a refusal is returned here, and `Ok` says only that
    /// no limit and no check said no. The connection's bookkeeping and the
    /// early-data rule are not applied, since nothing is sent on. The
    /// messages that follow are judged one by one all the same (DX11604).
    fn judge(&mut self, message: Message) -> Result<(), Refusal>;

    /// Stores `data` as a blob. `ask` says who asks: a message made with
    /// [`Message::store_blob`] that carries the request's id, credential and
    /// early-data mark. The gateway's limits, bookkeeping and check slots
    /// apply to it as to any command, and so does the early-data rule: a
    /// store that arrived as early data is refused as
    /// [`TooEarly`](zr_core::RefusalCode::TooEarly). The outcome arrives as
    /// [`Reply::BlobStored`](crate::Reply::BlobStored) or a refusal.
    fn store_blob(&mut self, ask: Message, data: Bytes) -> Result<(), Refusal>;

    /// Loads a stored blob. `ask` is a message made with
    /// [`Message::load_blob`], checked as a query. The outcome arrives as
    /// [`Reply::Blob`](crate::Reply::Blob) or a refusal.
    fn load_blob(&mut self, ask: Message, blob: BlobRef) -> Result<(), Refusal>;
    /// Lets go of the subscription made under `request`, without an answer,
    /// for a carrier that no longer wants it: the stream it was made on has
    /// gone, and an unsubscribe was refused. Never refused itself; the
    /// partition is told as soon as its queue has room. Does nothing if the
    /// connection holds no subscription under `request`.
    fn drop_subscription(&mut self, request: RequestId);

    /// The wall-clock time, for protocol fields such as a `Date` header.
    fn wall(&self) -> Timestamp;

    /// The server's budget for what connections hold for their clients.
    /// Carriers charge against it what they hold between calls: the bodies
    /// of requests still arriving, and output the client has not taken.
    /// They are not alone in charging the server's budget: the gateway
    /// charges it the keys of the subscriptions a connection holds, with a
    /// charge of its own that does not go through this method.
    fn budget(&self) -> &Budget;

    /// Judges a message as [`Dispatch::judge`] does, and says who the
    /// checks found its sender to be.
    ///
    /// For a carrier that keeps something for a client between
    /// connections, as MQTT keeps a session, and must know whose it is. A
    /// refusal is the one `judge` would give. `Ok(Some(_))` holds the
    /// principal and the tenant the checks left on the message, either of
    /// them empty if no check set it: only a check says who sent a message,
    /// so what the carrier set is cleared before they run. A tenant may be
    /// set where the principal is not, for a message with no credential
    /// that a check let through as anonymous. `Ok(None)` says the gateway
    /// does not tell who the sender is, which is not the same as checks
    /// that established no one.
    ///
    /// It costs what `judge` costs: the same limits and checks, run once.
    /// The default calls [`Dispatch::judge`] and returns `Ok(None)`. A
    /// `Dispatch` that hands its calls to another passes this one on too,
    /// or its carriers are never told.
    fn judge_caller(&mut self, message: Message) -> Result<Option<Judged>, Refusal> {
        self.judge(message).map(|()| None)
    }

    /// Records that a request whose first byte arrived at `started` (in the
    /// connection's monotonic nanoseconds) has had the last byte of its answer
    /// handed to the connection. The default ignores it.
    fn request_finished(&mut self, started: Nanos) {
        let _ = started;
    }
}

/// Who the gateway's checks found the sender of a judged message to be:
/// what [`Dispatch::judge_caller`] returns for a message they let through.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Judged {
    /// The principal a check set, empty if none did.
    pub principal: Bytes,
    /// The tenant a check set, empty if none did.
    pub tenant: Bytes,
}

impl Judged {
    /// The sender `principal` of the tenant `tenant`.
    pub fn new(principal: impl Into<Bytes>, tenant: impl Into<Bytes>) -> Judged {
        Judged {
            principal: principal.into(),
            tenant: tenant.into(),
        }
    }
}

/// A credential that the messages of one batch share, and what the gateway
/// made of it.
///
/// A carrier makes one for each batch it reads and hands it to
/// [`Dispatch::submit_shared`] with each of the batch's messages, in the
/// same call to the carrier. It starts out knowing nothing, and the gateway
/// keeps in it what its checks decided, for the next message.
#[derive(Clone, Debug, Default)]
pub struct SharedCredential {
    credential: Bytes,
    pub(crate) decided: Option<Decided>,
}

impl SharedCredential {
    /// A shared credential that nothing has been decided about.
    pub fn new(credential: Bytes) -> SharedCredential {
        SharedCredential {
            credential,
            decided: None,
        }
    }

    /// The credential.
    pub fn credential(&self) -> &Bytes {
        &self.credential
    }
}

/// What the checks that look at nothing but the credential decided about a
/// shared credential, and on which connection and at what time: the
/// principal and tenant they set, or their refusal, and what they granted.
#[derive(Clone, Debug)]
pub(crate) struct Decided {
    pub(crate) conn: u64,
    pub(crate) now: Nanos,
    pub(crate) wall: Timestamp,
    pub(crate) outcome: Result<(Bytes, Bytes), Refusal>,
    /// What those checks know of the credential, kept for the batch's
    /// subscribes: see [`Check::grant`](crate::Check::grant).
    pub(crate) grant: Option<Grant>,
}
