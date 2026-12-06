//! The gateway message, the adapter and connection interfaces, check slots,
//! routing and delivery.
//!
//! Every protocol the server speaks is turned into the same [`Message`] and
//! answered with the same [`Outbound`]. A [`Carrier`] does that for one
//! protocol on one [`Connection`]; the gateway behind [`Dispatch`] applies
//! limits and [`Check`]s and routes the message to the partition that owns
//! its key.

#![forbid(unsafe_code)]

pub mod budget;
pub mod carrier;
pub mod check;
pub mod codec;
pub mod conn;
pub mod gate;
pub mod message;
pub mod pace;
pub mod testing;

pub use budget::{Budget, Charge, Refused};
pub use carrier::{Carrier, Dispatch, Judged, SharedCredential};
pub use check::{
    ChangeRefusal, Changed, Check, CheckCtx, Checks, Ends, Freshness, Grant, Hold, Lineup,
    RetireKey, Revocation, Revoke, Slot, Taken, Unrevoke, Verdict,
};
pub use conn::{
    CloseReason, ConnEvent, ConnInfo, Connection, Read, StreamError, StreamId, StreamKind,
    Transport, VerifiedName,
};
pub use gate::{Backend, ConnGate, ConnState, Gateway, GatewayStats, Limits, MAX_KEY_PREFIX};
pub use message::{
    After, BLOB_LOAD, BLOB_STORE, IdemInput, Kind, Message, Outbound, Reply, RequestId,
};
pub use pace::Pace;
