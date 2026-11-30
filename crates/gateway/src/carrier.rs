//! The carrier interface: one protocol, spoken on one connection.

use bytes::Bytes;
use zr_core::{BlobRef, Nanos, Refusal, Timestamp};

use crate::budget::Budget;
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
    fn budget(&self) -> &Budget;
}
