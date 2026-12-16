//! The carrier interface: one protocol, spoken on one connection.

use bytes::Bytes;
use zr_core::{BlobRef, Nanos, PartitionId, Refusal, RefusalCode, Timestamp};

use crate::budget::Budget;
use crate::check::Grant;
use crate::conn::Connection;
use crate::message::{Message, Outbound, RequestId};

/// Default maximum `MESSAGE` frame length (64 KiB) enforced on an attached
/// partition-affine native connection.
pub const ATTACHED_MAX_FRAME: usize = 64 * 1024;

/// Default maximum `MESSAGE_BATCH` frame length (64 KiB) enforced on an
/// attached partition-affine native connection.
pub const ATTACHED_MAX_BATCH_FRAME: usize = 64 * 1024;

/// Default maximum messages per `MESSAGE_BATCH` enforced on an attached
/// partition-affine native connection.
pub const ATTACHED_MAX_BATCH: usize = 1024;

/// Frame limits announced in `ATTACHED` and enforced on a partition-affine
/// native connection after a partition thread adopts it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AttachedLimits {
    /// Maximum length of a `MESSAGE` frame (and one more than a batch entry).
    pub max_frame: usize,
    /// Maximum length of a `STORE_BLOB` frame (`0` disallows blob frames).
    pub max_blob_frame: usize,
    /// Maximum length of a `MESSAGE_BATCH` frame.
    pub max_batch_frame: usize,
    /// Maximum messages in a `MESSAGE_BATCH` frame (at least `1`).
    pub max_batch: usize,
}

impl Default for AttachedLimits {
    fn default() -> AttachedLimits {
        AttachedLimits {
            max_frame: ATTACHED_MAX_FRAME,
            max_blob_frame: 0,
            max_batch_frame: ATTACHED_MAX_BATCH_FRAME,
            max_batch: ATTACHED_MAX_BATCH,
        }
    }
}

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

    /// Returns the partition id waiting for connection hand-over when the
    /// carrier has accepted an attach request and is holding further input.
    ///
    /// Returns `None` for ordinary connections and for protocols that do not
    /// support partition attachment.
    fn pending_attach(&self) -> Option<PartitionId> {
        None
    }

    /// Completes a pending partition hand-over reported by
    /// [`Carrier::pending_attach`].
    ///
    /// `Ok(limits)` confirms adoption by the target partition thread, lowers
    /// inbound frame limits to the intersection with `limits`, queues a
    /// successful `ATTACHED` response, and resumes held input. `Err(code)`
    /// rolls back a failed hand-over (for example, a dock that closed while
    /// moving the connection), queues a refused `ATTACHED` response, keeps
    /// ordinary limits, and resumes held input.
    ///
    /// The default does nothing.
    fn finish_attach(
        &mut self,
        conn: &mut dyn Connection,
        gateway: &mut dyn Dispatch,
        outcome: Result<AttachedLimits, RefusalCode>,
        now: Nanos,
    ) {
        let _ = (conn, gateway, outcome, now);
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
    /// messages share, as the messages of one batch do, or as the message a
    /// request sends shares the credential of the head
    /// [`Dispatch::judge_head`] judged.
    ///
    /// A message with no credential of its own is given `shared`'s, and is
    /// then taken as [`Dispatch::submit`] would take it, with one
    /// difference: the gateway may run the checks that look at nothing but
    /// the credential (see [`Check::credential_only`](crate::Check::credential_only))
    /// once for all the messages that share it, and give the others what
    /// they decided. Every other limit and check applies to each message on
    /// its own, and a refusal refuses that message alone. A message whose
    /// own credential is the shared one is taken the same way; one with
    /// another credential is taken as [`Dispatch::submit`] takes it.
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

    /// Stores a blob as [`Dispatch::store_blob`] does, for a request whose
    /// head [`Dispatch::judge_head`] judged: `shared` is what it returned.
    /// Where `ask`'s credential is the one judged at the head, the checks
    /// that look at nothing but the credential are not run again while what
    /// they decided still holds, as for the messages of a batch (see
    /// [`Dispatch::submit_shared`]); every other limit and check applies.
    ///
    /// The default calls [`Dispatch::store_blob`], which runs every check.
    /// A `Dispatch` that hands its calls to another passes this one on too.
    fn store_blob_shared(
        &mut self,
        ask: Message,
        data: Bytes,
        shared: &mut SharedCredential,
    ) -> Result<(), Refusal> {
        let _ = shared;
        self.store_blob(ask, data)
    }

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

    /// Judges the caller of a request by a message made from its head,
    /// before anything of the request is held for it: the size limits, and
    /// the checks that say who sent it and whether it may send it, those of
    /// [`Slot::Authenticate`](crate::Slot::Authenticate),
    /// [`Slot::Tenant`](crate::Slot::Tenant) and
    /// [`Slot::Authorize`](crate::Slot::Authorize). Rate limits and custom
    /// checks do not run: they run once, for what the request sends when
    /// it has arrived.
    ///
    /// For a carrier that would otherwise hold the body of a request from
    /// a caller nobody has judged until the body is whole. As with
    /// [`Dispatch::judge`], nothing is queued and no reply comes, and the
    /// messages the request sends later are judged all the same.
    ///
    /// What the checks that look at nothing but the credential decided
    /// (see [`Check::credential_only`](crate::Check::credential_only)) is
    /// returned, for the carrier to hand to [`Dispatch::submit_shared`] or
    /// [`Dispatch::store_blob_shared`] with what the whole request sends:
    /// those checks are then not run for it again, so one that counts a
    /// credential, as an authentication check counts those that fail, counts
    /// the request once. What they decided is taken again only on the same
    /// connection, for the same credential, and while what they granted
    /// still holds, as a subscription's grant does: once it has run out or
    /// a check no longer holds it, they run again. The other checks of the
    /// three slots decide on the message itself and may rewrite it, so they
    /// run for the head and again for the whole message.
    ///
    /// The default calls [`Dispatch::judge`], which runs every check, and
    /// returns a [`SharedCredential`] with nothing decided. A `Dispatch` that
    /// hands its calls to another passes this one on too.
    fn judge_head(&mut self, message: Message) -> Result<SharedCredential, Refusal> {
        let credential = message.credential.clone();
        self.judge(message)
            .map(|()| SharedCredential::new(credential))
    }

    /// Records that a request whose first byte arrived at `started` (in the
    /// connection's monotonic nanoseconds) has had the last byte of its answer
    /// handed to the connection. The default ignores it.
    fn request_finished(&mut self, started: Nanos) {
        let _ = started;
    }

    /// Asks the host to attach this connection to `partition`'s serving thread.
    ///
    /// Called only before the connection's first request when both sides have
    /// negotiated the partition-affine capability. Returning `Ok(())` instructs
    /// the carrier to hold all following input until the host invokes
    /// [`Carrier::finish_attach`]. Returning `Err(refusal)` leaves the
    /// connection on its current thread as an ordinary connection.
    ///
    /// The default refuses with [`RefusalCode::Unsupported`].
    fn attach(&mut self, partition: PartitionId) -> Result<(), Refusal> {
        let _ = partition;
        Err(Refusal::new(
            RefusalCode::Unsupported,
            "partition-affine connections are not enabled",
        ))
    }

    /// The number of partitions announced in the native hello when not already
    /// set directly on the carrier. The default returns `None`.
    fn partitions(&self) -> Option<u32> {
        None
    }

    /// Whether the host advertises the partition-affine capability in the
    /// native hello. The default returns `false`.
    fn supports_attach(&self) -> bool {
        false
    }

    /// Whether the carrier must stop decoding further frames for the remainder
    /// of the current turn (between frames, keeping unread bytes buffered).
    ///
    /// Evaluated per connection so a resident driver can pause frame intake
    /// during hand-out steps or once a turn's decoded-frame allowance is spent,
    /// while still reserving reads so continuous pushes cannot starve a
    /// connection's next request. The default returns `false`.
    fn input_paused(&self) -> bool {
        false
    }

    /// Reports the wire length (type byte plus body) of a complete frame
    /// decoded on this connection during the current turn, so a budgeted
    /// caller can enforce a per-turn decoded-frame allowance via
    /// [`Dispatch::input_paused`]. The default ignores it.
    fn frame_decoded(&mut self, bytes: usize) {
        let _ = bytes;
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
///
/// [`Dispatch::judge_head`] returns one for the head of a request, which
/// the carrier keeps until the request has arrived and hands back with
/// what it sends.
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
    pub(crate) outcome: Result<(Bytes, Bytes, bool), Refusal>,
    /// What those checks know of the credential, kept for the batch's
    /// subscribes: see [`Check::grant`](crate::Check::grant).
    pub(crate) grant: Option<Grant>,
    /// How many checks at the front of the line decided it.
    pub(crate) covers: usize,
    /// Decided at the head of a request: taken again at a later time on the
    /// same connection while `grant` holds, not only at the same time.
    pub(crate) head: bool,
}
