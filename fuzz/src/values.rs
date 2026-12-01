//! Gateway messages and replies built from a fuzz input, for the targets
//! that carry them.

use bytes::Bytes;
use zr_core::{BlobRef, IdemKey, Lsn, Position, Refusal, RefusalCode};
use zr_gateway::{Kind, Message, Reply, RequestId};

use crate::input::{Input, Script};

/// One of the five kinds.
pub fn kind(b: u8) -> Kind {
    match b % 5 {
        0 => Kind::Command,
        1 => Kind::Query,
        2 => Kind::Signal,
        3 => Kind::Subscribe,
        _ => Kind::Unsubscribe,
    }
}

/// A position anywhere.
pub fn position(input: &mut Input<'_>) -> Position {
    Position {
        partition: input.u32(),
        lsn: Lsn(input.u64()),
    }
}

/// Bytes, as a piece of the input.
pub fn bytes(input: &mut Input<'_>) -> Bytes {
    Bytes::copy_from_slice(input.piece())
}

/// A message: a byte of flags, the kind, the request id, the name, the key,
/// the credential and the payload, and then an idempotency key and a
/// position if the flags ask for them.
pub fn message(input: &mut Input<'_>) -> Message {
    let flags = input.byte();
    let mut message = Message::new(kind(input.byte()), input.u64());
    message.name = Bytes::from(String::from_utf8_lossy(input.piece()).into_owned());
    message.key = bytes(input);
    message.credential = bytes(input);
    message.payload = bytes(input);
    if flags & 1 != 0 {
        message.idem = Some(IdemKey(
            u128::from(input.u64()) << 64 | u128::from(input.u64()),
        ));
    }
    if flags & 2 != 0 {
        message.after = Some(position(input));
    }
    message
}

/// Writes `message` as [`message`] reads it. Every field must fit a piece.
pub fn write_message(script: &mut Script, message: &Message) {
    let flags = u8::from(message.idem.is_some()) | u8::from(message.after.is_some()) << 1;
    script
        .byte(flags)
        .byte(match message.kind {
            Kind::Command => 0,
            Kind::Query => 1,
            Kind::Signal => 2,
            Kind::Subscribe => 3,
            Kind::Unsubscribe => 4,
        })
        .u64(message.request)
        .piece(&message.name)
        .piece(&message.key)
        .piece(&message.credential)
        .piece(&message.payload);
    if let Some(idem) = message.idem {
        script.u64((idem.0 >> 64) as u64).u64(idem.0 as u64);
    }
    if let Some(after) = message.after {
        script.u32(after.partition).u64(after.lsn.0);
    }
}

/// What a client that keeps to a few request ids and keys asks next: see
/// [`narrow`].
#[derive(Clone, Debug)]
pub enum Narrow {
    /// A message.
    Message(Box<Message>),
    /// A blob to store, under this request id.
    Store(RequestId),
    /// A blob to load, under this request id.
    Load(RequestId),
}

impl Narrow {
    /// A subscription, as [`narrow_byte`] counts what is asked.
    pub const SUBSCRIBE: u8 = 0;
    /// The end of a subscription.
    pub const UNSUBSCRIBE: u8 = 2;
    /// A query.
    pub const QUERY: u8 = 4;
    /// A command.
    pub const COMMAND: u8 = 5;
    /// A blob to store.
    pub const STORE: u8 = 6;
    /// A blob to load.
    pub const LOAD: u8 = 7;
}

/// The two keys such a client uses. They differ in length, so that a count
/// of bytes shows which of them is kept.
const NARROW_KEYS: [&str; 2] = ["k", "other"];

/// A request read from one byte, from a client that keeps to four request
/// ids and two keys, so that a short input uses an id again, asks under the
/// id of a subscription, and ends a subscription that is ending already.
///
/// The two low bits give the request id, 1 to 4, the next bit the key, and
/// the three after that what is asked: a subscription or its end, each
/// twice as often as a query, a command, a blob to store or one to load.
pub fn narrow(b: u8) -> Narrow {
    let request = 1 + RequestId::from(b & 3);
    let key = NARROW_KEYS[usize::from(b >> 2 & 1)];
    let message = match b >> 3 & 7 {
        0 | 1 => Message::subscribe(request, key),
        2 | 3 => Message::unsubscribe(request, key),
        4 => Message::query(request, "get", key, ""),
        5 => Message::command(request, "set", key, "v"),
        6 => return Narrow::Store(request),
        _ => return Narrow::Load(request),
    };
    Narrow::Message(Box::new(message))
}

/// The byte [`narrow`] reads as `what`, one of the constants of [`Narrow`],
/// under request id `request`, 1 to 4, with the second key if `other`.
pub fn narrow_byte(what: u8, request: RequestId, other: bool) -> u8 {
    (what & 7) << 3 | u8::from(other) << 2 | (request.wrapping_sub(1) & 3) as u8
}

/// Writes a refusal with this code, detail and time to retry after, as
/// [`refusal`] reads one. The code must be one of the first twelve.
pub fn write_refusal(script: &mut Script, code: RefusalCode, detail: &str, retry_after_ms: u32) {
    script
        .byte(code as u8 - 1)
        .piece(detail.as_bytes())
        .u32(retry_after_ms);
}

/// A refusal of any kind, with a detail and a time to retry after.
pub fn refusal(input: &mut Input<'_>) -> Refusal {
    let code = RefusalCode::from_u8(input.byte() % 12 + 1).expect("codes run from 1 to 12");
    let mut refusal = Refusal::new(code, String::from_utf8_lossy(input.piece()).into_owned());
    refusal.retry_after_ms = input.u32();
    refusal
}

/// A blob reference: up to 32 bytes of hash, the rest zero, and a length.
pub fn blob(input: &mut Input<'_>) -> BlobRef {
    let mut hash = [0u8; 32];
    let given = input.take(32);
    hash[..given.len()].copy_from_slice(given);
    BlobRef {
        hash,
        len: input.u64(),
    }
}

/// A reply of any of the eleven kinds.
pub fn reply(input: &mut Input<'_>) -> Reply {
    match input.byte() % 11 {
        0 => Reply::Accepted {
            position: position(input),
            body: bytes(input),
        },
        1 => Reply::Rejected { body: bytes(input) },
        2 => Reply::Answer {
            position: position(input),
            body: bytes(input),
        },
        3 => Reply::Signalled,
        4 => Reply::Subscribed {
            position: position(input),
        },
        5 => Reply::Unsubscribed,
        6 => Reply::Push {
            topic: bytes(input),
            position: position(input),
            body: bytes(input),
        },
        7 => Reply::Lagged {
            topic: bytes(input),
            position: position(input),
        },
        8 => Reply::BlobStored { blob: blob(input) },
        9 => Reply::Blob {
            blob: blob(input),
            body: bytes(input),
        },
        _ => Reply::Refused(refusal(input)),
    }
}
